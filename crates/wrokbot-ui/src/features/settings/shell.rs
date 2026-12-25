//! Settings section container. Secondary navigation lives in Zone 2 (`AppSidebar`).

use leptos::prelude::*;

use crate::i18n::{t_string, use_i18n};
use crate::shell::layout::set_shell_title;

/// Settings secondary shell. The global App shell remains the only owner of `<main>`.
#[component]
pub fn SettingsShell(children: Children) -> impl IntoView {
    let i18n = use_i18n();
    set_shell_title(move || vec![t_string!(i18n, settings.title).to_owned()]);
    view! {
        <div class="ob-section-shell">
            <div class="ob-section-content">
                {children()}
            </div>
        </div>
    }
}
