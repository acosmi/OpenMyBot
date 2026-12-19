//! Administrator resource destination. Missing manager support is distinct from an empty inventory.
use crate::{
    api::desktop_transport::is_tauri_host,
    features::{
        admin::server_only_admin_surfaces_visible,
        layout::{PageEmpty, PageHeader, PageSection, PageShell},
    },
    i18n::{t, t_string, use_i18n},
};
use leptos::prelude::*;

#[component]
pub(crate) fn AdminComputersPage() -> impl IntoView {
    let i18n = use_i18n();
    let show_server_only = server_only_admin_surfaces_visible(is_tauri_host());
    view! {
        <PageShell>
            <PageHeader heading_id="computers-title" title=move || t_string!(i18n, computer.admin_title).to_owned() description=move || t_string!(i18n, computer.admin_description).to_owned()/>
            <PageSection heading_id="computers-inventory" title=move || t_string!(i18n, computer.inventory).to_owned()>
                <PageEmpty>{move || t!(i18n, computer.manager_pending)}</PageEmpty>
                <p class="ob-page-intro">{move || t!(i18n, computer.manager_pending_body)}</p>
            </PageSection>
            <PageSection heading_id="computers-controls" title=move || t_string!(i18n, computer.control_boundary).to_owned()>
                <p class="ob-page-intro">{move || t!(i18n, computer.control_boundary_body)}</p>
                {show_server_only.then(|| view! {
                    <a class="ob-plugin-link" href="/admin/boundaries">{move || t!(i18n, computer.configure_policy)}</a>
                    <a class="ob-plugin-link" href="/admin/audit">{move || t!(i18n, computer.review_audit)}</a>
                })}
            </PageSection>
        </PageShell>
    }
}
