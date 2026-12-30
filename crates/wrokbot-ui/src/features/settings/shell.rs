//! Settings section container rendered inside the D8 secondary Settings modal dialog.

use leptos::prelude::*;

use crate::features::settings::modal_shell::SettingsModalShell;
use crate::i18n::{t_string, use_i18n};
use crate::shell::layout::set_shell_title;

/// Settings secondary shell rendered inside the floating two-pane modal dialog.
#[component]
pub fn SettingsShell(children: Children) -> impl IntoView {
    let i18n = use_i18n();
    set_shell_title(move || vec![t_string!(i18n, settings.title).to_owned()]);
    view! {
        <SettingsModalShell>
            <div class="ob-section-shell">
                <div class="ob-section-content">
                    {children()}
                </div>
            </div>
        </SettingsModalShell>
    }
}
