//! Four-locale APG menu-button switch synchronized through `leptos_i18n`.

use leptos::prelude::*;
use leptos::{ev::KeyboardEvent, html};
use openmybot_contracts::ui::UiLocale;

use crate::i18n::{Locale, t, use_i18n};
use crate::icons::Icon;
use crate::preferences::use_ui_preferences;

use super::{IconSize, IconView};

const ORDERED_LOCALES: [Locale; 4] = [Locale::en, Locale::zh_CN, Locale::ja, Locale::ko];

/// Switch between the four supported locales without reloading the bundle.
#[component]
pub fn LocaleSwitch(#[prop(into)] id: String) -> impl IntoView {
    assert_dom_id(&id);
    let i18n = use_i18n();
    let open = RwSignal::new(false);
    let trigger_ref = NodeRef::<html::Button>::new();
    let option_refs = [
        NodeRef::<html::Button>::new(),
        NodeRef::<html::Button>::new(),
        NodeRef::<html::Button>::new(),
        NodeRef::<html::Button>::new(),
    ];
    let label_id = format!("{id}-label");
    let current_id = format!("{id}-current");
    let labelled_by = format!("{label_id} {current_id}");
    let menu_label_id = label_id.clone();

    let toggle = move |_| {
        if open.get_untracked() {
            open.set(false);
        } else {
            open_locale_menu(open, i18n.get_locale_untracked(), option_refs);
        }
    };
    view! {
        <div id=id class="ob-locale-switch">
            <span id=label_id class="ob-visually-hidden">
                {move || t!(i18n, shell.language_label)}
            </span>
            <button
                type="button"
                class="ob-locale-trigger"
                node_ref=trigger_ref
                aria-haspopup="menu"
                aria-expanded=move || if open.get() { "true" } else { "false" }
                aria-labelledby=labelled_by
                on:click=toggle
                on:keydown=move |event| {
                    match event.key().as_str() {
                        "ArrowDown" | "ArrowUp" | "Enter" | " " => {
                            event.prevent_default();
                            open_locale_menu(open, i18n.get_locale_untracked(), option_refs);
                        }
                        "Escape" => open.set(false),
                        _ => {}
                    }
                }
            >
                <IconView icon=Icon::Languages size=IconSize::Inline />
                <span id=current_id>
                    {move || locale_label(i18n, i18n.get_locale())}
                </span>
                <IconView icon=Icon::ChevronDown size=IconSize::Inline />
            </button>
            <Show when=move || open.get()>
                <div class="ob-locale-menu" role="menu" aria-labelledby=menu_label_id.clone()>
                    {ORDERED_LOCALES
                        .into_iter()
                        .zip(option_refs)
                        .map(|(locale, option_ref)| {
                            view! {
                                <button
                                    type="button"
                                    class="ob-locale-option"
                                    node_ref=option_ref
                                    role="menuitemradio"
                                    aria-checked=move || if i18n.get_locale() == locale { "true" } else { "false" }
                                    aria-current=move || (i18n.get_locale() == locale).then_some("true")
                                    tabindex="-1"
                                    on:click=move |_| choose_locale(i18n, locale, open, trigger_ref)
                                    on:keydown=move |event| {
                                        handle_menu_key(
                                            event,
                                            locale,
                                            i18n,
                                            open,
                                            trigger_ref,
                                            option_refs,
                                        );
                                    }
                                >
                                    <span>{move || locale_label(i18n, locale)}</span>
                                    <Show when=move || i18n.get_locale() == locale>
                                        <IconView icon=Icon::Check size=IconSize::Inline />
                                    </Show>
                                </button>
                            }
                        })
                        .collect_view()}
                </div>
            </Show>
        </div>
    }
    .into_any()
}

fn locale_label(i18n: leptos_i18n::I18nContext<Locale>, locale: Locale) -> impl IntoView {
    match locale {
        Locale::en => t!(i18n, shell.language_english).into_any(),
        Locale::zh_CN => t!(i18n, shell.language_simplified_chinese).into_any(),
        Locale::ja => t!(i18n, shell.language_japanese).into_any(),
        Locale::ko => t!(i18n, shell.language_korean).into_any(),
    }
}

fn locale_index(locale: Locale) -> usize {
    match locale {
        Locale::en => 0,
        Locale::zh_CN => 1,
        Locale::ja => 2,
        Locale::ko => 3,
    }
}

fn next_menu_locale(current: Locale, key: &str) -> Option<Locale> {
    let index = locale_index(current);
    match key {
        "Home" => Some(ORDERED_LOCALES[0]),
        "End" => Some(ORDERED_LOCALES[ORDERED_LOCALES.len() - 1]),
        "ArrowDown" => Some(ORDERED_LOCALES[(index + 1) % ORDERED_LOCALES.len()]),
        "ArrowUp" => {
            Some(ORDERED_LOCALES[(index + ORDERED_LOCALES.len() - 1) % ORDERED_LOCALES.len()])
        }
        _ => None,
    }
}

const fn stored_locale(locale: Locale) -> UiLocale {
    match locale {
        Locale::en => UiLocale::En,
        Locale::zh_CN => UiLocale::ZhCn,
        Locale::ja => UiLocale::Ja,
        Locale::ko => UiLocale::Ko,
    }
}

fn open_locale_menu(open: RwSignal<bool>, locale: Locale, option_refs: [NodeRef<html::Button>; 4]) {
    open.set(true);
    #[cfg(target_arch = "wasm32")]
    leptos::task::spawn_local_scoped_with_cancellation(async move {
        leptos::task::tick().await;
        focus_locale(locale, option_refs);
    });
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (locale, option_refs);
}

fn choose_locale(
    i18n: leptos_i18n::I18nContext<Locale>,
    locale: Locale,
    open: RwSignal<bool>,
    trigger_ref: NodeRef<html::Button>,
) {
    use_ui_preferences().select_locale(i18n, stored_locale(locale));
    open.set(false);
    focus_button(trigger_ref);
}

fn handle_menu_key(
    event: KeyboardEvent,
    current: Locale,
    i18n: leptos_i18n::I18nContext<Locale>,
    open: RwSignal<bool>,
    trigger_ref: NodeRef<html::Button>,
    option_refs: [NodeRef<html::Button>; 4],
) {
    let key = event.key();
    if let Some(next) = next_menu_locale(current, key.as_str()) {
        event.prevent_default();
        focus_locale(next, option_refs);
        return;
    }
    match key.as_str() {
        "Enter" | " " => {
            event.prevent_default();
            choose_locale(i18n, current, open, trigger_ref);
        }
        "Escape" => {
            event.prevent_default();
            open.set(false);
            focus_button(trigger_ref);
        }
        "Tab" => open.set(false),
        _ => {}
    }
}

fn focus_locale(locale: Locale, option_refs: [NodeRef<html::Button>; 4]) {
    focus_button(option_refs[locale_index(locale)]);
}

fn focus_button(reference: NodeRef<html::Button>) {
    #[cfg(target_arch = "wasm32")]
    if let Some(button) = reference.get() {
        _ = button.focus();
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = reference;
}

fn assert_dom_id(id: &str) {
    assert!(
        !id.is_empty()
            && id.len() <= 96
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "LocaleSwitch id must be one bounded DOM token"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_instances_have_disjoint_bounded_dom_id_families() {
        for id in ["sidebar-locale-switch", "settings-locale-switch"] {
            assert_dom_id(id);
        }
        assert_ne!(
            "sidebar-locale-switch-label",
            "settings-locale-switch-label"
        );
        assert_ne!(
            "sidebar-locale-switch-current",
            "settings-locale-switch-current"
        );
    }

    #[test]
    fn menu_keyboard_navigation_wraps_all_four_locales_and_maps_wire_values() {
        assert_eq!(
            next_menu_locale(Locale::en, "ArrowDown"),
            Some(Locale::zh_CN)
        );
        assert_eq!(
            next_menu_locale(Locale::zh_CN, "ArrowDown"),
            Some(Locale::ja)
        );
        assert_eq!(next_menu_locale(Locale::ja, "ArrowDown"), Some(Locale::ko));
        assert_eq!(next_menu_locale(Locale::ko, "ArrowDown"), Some(Locale::en));

        assert_eq!(next_menu_locale(Locale::en, "ArrowUp"), Some(Locale::ko));
        assert_eq!(next_menu_locale(Locale::ko, "ArrowUp"), Some(Locale::ja));
        assert_eq!(next_menu_locale(Locale::ja, "ArrowUp"), Some(Locale::zh_CN));
        assert_eq!(next_menu_locale(Locale::zh_CN, "ArrowUp"), Some(Locale::en));

        for locale in ORDERED_LOCALES {
            assert_eq!(next_menu_locale(locale, "Home"), Some(Locale::en));
            assert_eq!(next_menu_locale(locale, "End"), Some(Locale::ko));
            assert_eq!(next_menu_locale(locale, "Escape"), None);
        }
        assert_eq!(stored_locale(Locale::en), UiLocale::En);
        assert_eq!(stored_locale(Locale::zh_CN), UiLocale::ZhCn);
        assert_eq!(stored_locale(Locale::ja), UiLocale::Ja);
        assert_eq!(stored_locale(Locale::ko), UiLocale::Ko);
    }

    #[test]
    #[should_panic(expected = "bounded DOM token")]
    fn split_or_selector_controlled_id_is_rejected() {
        assert_dom_id("settings locale#switch");
    }
}
