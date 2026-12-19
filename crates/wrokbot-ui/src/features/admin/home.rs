//! Administrator landing page with only implemented destinations.

use leptos::prelude::*;

use crate::api::desktop_transport::is_tauri_host;
use crate::features::admin::server_only_admin_surfaces_visible;
use crate::features::layout::{PageHeader, PageRows, PageShell, PageWidth};
use crate::i18n::{t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{IconSize, IconView};

/// Grouped administrator landing page. Broken future destinations are intentionally absent.
#[component]
pub fn AdminHomePage() -> impl IntoView {
    let i18n = use_i18n();
    let show_server_only = server_only_admin_surfaces_visible(is_tauri_host());
    view! {
        <PageShell width=PageWidth::Content>
            <PageHeader
                heading_id="admin-home-title"
                title=move || t_string!(i18n, admin.title).to_owned()
                title_in_top_bar=true
                description=move || t_string!(i18n, admin.overview_intro).to_owned()
            />
            <PageRows>
                {show_server_only.then(|| view! {
                    <AdminOverviewRow
                        href="/admin/people"
                        icon=Icon::Users
                        title=move || t_string!(i18n, admin.nav_people).to_owned()
                        description=move || t_string!(i18n, admin.people_intro).to_owned()
                    />
                    <AdminOverviewRow
                        href="/admin/boundaries"
                        icon=Icon::Shield
                        title=move || t_string!(i18n, boundaries.title).to_owned()
                        description=move || t_string!(i18n, boundaries.intro).to_owned()
                    />
                })}
                <AdminOverviewRow
                    href="/admin/plugins"
                    icon=Icon::Plug
                    title=move || t_string!(i18n, plugins.title).to_owned()
                    description=move || t_string!(i18n, plugins.intro).to_owned()
                />
                <AdminOverviewRow
                    href="/admin/credentials"
                    icon=Icon::Key
                    title=move || t_string!(i18n, credentials.title).to_owned()
                    description=move || t_string!(i18n, credentials.intro).to_owned()
                />
                <AdminOverviewRow
                    href="/admin/skills"
                    icon=Icon::FileText
                    title=move || t_string!(i18n, skills.deployment_title).to_owned()
                    description=move || t_string!(i18n, skills.deployment_intro).to_owned()
                />
                <AdminOverviewRow
                    href="/admin/computers"
                    icon=Icon::Monitor
                    title=move || t_string!(i18n, computer.admin_title).to_owned()
                    description=move || t_string!(i18n, computer.admin_description).to_owned()
                />
                <AdminOverviewRow
                    href="/admin/components"
                    icon=Icon::LayoutGrid
                    title=move || t_string!(i18n, admin.nav_components).to_owned()
                    description=move || t_string!(i18n, admin.components_intro).to_owned()
                />
                {show_server_only.then(|| view! {
                    <AdminOverviewRow
                        href="/admin/identity-providers"
                        icon=Icon::Landmark
                        title=move || t_string!(i18n, admin.nav_identity_providers).to_owned()
                        description=move || t_string!(i18n, admin.identity_providers_intro).to_owned()
                    />
                    <AdminOverviewRow
                        href="/admin/audit"
                        icon=Icon::ScrollText
                        title=move || t_string!(i18n, admin.nav_audit).to_owned()
                        description=move || t_string!(i18n, admin.audit_intro).to_owned()
                    />
                })}
                <AdminOverviewRow
                    href="/approvals"
                    icon=Icon::Inbox
                    title=move || t_string!(i18n, admin.nav_approvals).to_owned()
                    description=move || t_string!(i18n, admin.approvals_intro).to_owned()
                />
                <AdminOverviewRow
                    href="/admin/playground"
                    icon=Icon::Code
                    title=move || t_string!(i18n, admin.playground_title).to_owned()
                    description=move || t_string!(i18n, admin.playground_intro).to_owned()
                />
            </PageRows>
        </PageShell>
    }
    .into_any()
}

#[component]
fn AdminOverviewRow(
    href: &'static str,
    icon: Icon,
    #[prop(into)] title: TextProp,
    #[prop(into)] description: TextProp,
) -> impl IntoView {
    view! {
        <a class="ob-compact-row px-3 text-fg no-underline hover:bg-bg-subtle" href=href>
            <span class="text-fg-secondary" aria-hidden="true">
                <IconView icon=icon size=IconSize::Inline />
            </span>
            <div class="ob-compact-row-main">
                <strong class="text-sm font-semibold text-fg truncate">{move || title.get()}</strong>
                <span class="ob-compact-row-meta">{move || description.get()}</span>
            </div>
            <span class="text-fg-muted" aria-hidden="true">
                <IconView icon=Icon::ChevronRight size=IconSize::Inline />
            </span>
        </a>
    }
    .into_any()
}
