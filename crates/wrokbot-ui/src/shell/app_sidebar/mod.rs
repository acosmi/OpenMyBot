//! Zone 2 context-aware sidebar: static brand header + single collapse trigger, switching
//! across 4 route-driven modes (Chat / Capabilities / Settings / Admin), with a mobile Sheet
//! footer preserving all 28 routes on narrow viewports.

pub(crate) mod account;
mod assistants;
mod channels;

use leptos::prelude::*;
use leptos_router::hooks::use_location;

use crate::api::desktop_transport::is_tauri_host;
use crate::features::admin::server_only_admin_surfaces_visible;
use crate::features::computer::workspace::is_workbench_route;
use crate::features::layout::tab_current;
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    BrandMark, BrandWordmark, IconSize, IconView, Input, InputType, SidebarContent, SidebarFooter,
    SidebarGroup, SidebarGroupLabel, SidebarHeader, SidebarNavList, SidebarRow, SidebarTrigger,
    SidebarViewport, use_sidebar,
};

pub(crate) use self::account::{AccountMenu, ShellAccount, use_shell_account};
use self::assistants::SidebarAssistants;
use self::channels::SidebarChannels;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SidebarMode {
    Chat,
    Capabilities,
    Settings,
    Admin,
}

pub(crate) fn is_capabilities_route(pathname: &str) -> bool {
    tab_current(pathname, "/skills", true)
        || tab_current(pathname, "/settings/memory", true)
        || tab_current(pathname, "/settings/connected-accounts", true)
}

fn sidebar_mode(pathname: &str) -> SidebarMode {
    if tab_current(pathname, "/admin", true) {
        SidebarMode::Admin
    } else if is_capabilities_route(pathname) {
        SidebarMode::Capabilities
    } else if tab_current(pathname, "/settings", true) {
        SidebarMode::Settings
    } else {
        SidebarMode::Chat
    }
}

/// Production Zone 2 sidebar composition.
#[component]
pub fn AppSidebar() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let sidebar = use_sidebar();
    let account = use_shell_account();
    let search_open = RwSignal::new(false);
    let search = RwSignal::new(String::new());
    let mode_location = location.clone();
    let mode = Memo::new(move |_| sidebar_mode(&mode_location.pathname.get()));

    view! {
        <SidebarHeader>
            <a
                class="ob-sidebar-brand"
                href="/"
                aria-label=move || t_string!(i18n, common.app_name).to_owned()
            >
                <BrandMark />
                <BrandWordmark />
            </a>
            <SidebarTrigger
                secondary=true
                aria_label=move || t_string!(i18n, shell.sidebar_toggle).to_owned()
            />
        </SidebarHeader>
        <div class="ob-sidebar-card">
            <SidebarContent>
                // Keep Chat mode mounted (hidden on other modes) so the live channel socket and
                // expanded Bot chevrons persist across route navigation.
                <div class="ob-sidebar-group" hidden=move || mode.get() != SidebarMode::Chat>
                    <div class="ob-sidebar-top-actions">
                        <a class="ob-sidebar-new-btn" href="/">
                            <IconView icon=Icon::Plus size=IconSize::Inline />
                            <span>{move || t!(i18n, shell.nav_chat)}</span>
                        </a>
                        <button
                            class="ob-sidebar-search-toggle"
                            type="button"
                            aria-label=move || t_string!(i18n, shell.search_toggle).to_owned()
                            aria-expanded=move || search_open.get().to_string()
                            aria-controls="sidebar-search-panel"
                            on:click=move |_| search_open.update(|open| *open = !*open)
                        >
                            <IconView icon=Icon::Search size=IconSize::Inline />
                        </button>
                    </div>
                    <div id="sidebar-search-panel" hidden=move || !search_open.get()>
                        <Input
                            value=search
                            input_type=InputType::Search
                            aria_label=move || t_string!(i18n, channels.search_label).to_owned()
                            placeholder=move || t_string!(i18n, channels.search_placeholder)
                        />
                    </div>
                    <SidebarAssistants />
                    <SidebarChannels search />
                </div>

                <Show when=move || mode.get() == SidebarMode::Capabilities>
                    <CapabilitiesNav />
                </Show>
                <Show when=move || mode.get() == SidebarMode::Settings>
                    <SettingsNav />
                </Show>
                <Show when=move || mode.get() == SidebarMode::Admin && account.admin_visible.get()>
                    <AdminNav />
                </Show>
            </SidebarContent>
            <SidebarFooter>
                <Show when=move || sidebar.viewport() == SidebarViewport::Compact>
                    <MobilePrimaryNav />
                </Show>
                <AccountMenu compact_rail=false />
            </SidebarFooter>
        </div>
    }
}

#[component]
fn CapabilitiesNav() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let nav_current = move |href: &'static str| {
        let location = location.clone();
        Signal::derive(move || tab_current(&location.pathname.get(), href, true))
    };
    view! {
        <SidebarGroup>
            <SidebarGroupLabel>{move || t!(i18n, shell.nav_capabilities)}</SidebarGroupLabel>
            <SidebarNavList>
                <SidebarRow
                    href="/skills"
                    icon=Icon::WandSparkles
                    label=move || t_string!(i18n, shell.nav_skills).to_owned()
                    current=nav_current("/skills")
                />
                <SidebarRow
                    href="/settings/connected-accounts"
                    icon=Icon::Plug
                    label=move || t_string!(i18n, settings.nav_connected_accounts).to_owned()
                    current=nav_current("/settings/connected-accounts")
                />
                <SidebarRow
                    href="/settings/memory"
                    icon=Icon::Brain
                    label=move || t_string!(i18n, shell.nav_memory).to_owned()
                    current=nav_current("/settings/memory")
                />
            </SidebarNavList>
        </SidebarGroup>
    }
}

#[component]
fn SettingsNav() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let nav_current = move |href: &'static str, nested: bool| {
        let location = location.clone();
        Signal::derive(move || tab_current(&location.pathname.get(), href, nested))
    };
    view! {
        <SidebarGroup>
            <SidebarGroupLabel>{move || t!(i18n, settings.title)}</SidebarGroupLabel>
            <SidebarNavList>
                <SidebarRow
                    href="/settings"
                    icon=Icon::Settings
                    label=move || t_string!(i18n, settings.nav_general).to_owned()
                    current=nav_current("/settings", false)
                />
                <SidebarRow
                    href="/settings/models"
                    icon=Icon::Box
                    label=move || t_string!(i18n, models.title).to_owned()
                    current=nav_current("/settings/models", false)
                />
                <SidebarRow
                    href="/settings/connected-accounts"
                    icon=Icon::Plug
                    label=move || t_string!(i18n, settings.nav_connected_accounts).to_owned()
                    current=nav_current("/settings/connected-accounts", true)
                />
                <SidebarRow
                    href="/settings/memory"
                    icon=Icon::Brain
                    label=move || t_string!(i18n, shell.nav_memory).to_owned()
                    current=nav_current("/settings/memory", false)
                />
                <SidebarRow
                    href="/settings/components-gallery"
                    icon=Icon::LayoutGrid
                    label=move || t_string!(i18n, settings.nav_gallery).to_owned()
                    current=nav_current("/settings/components-gallery", true)
                />
            </SidebarNavList>
        </SidebarGroup>
    }
}

#[component]
fn AdminNav() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let show_server_only = server_only_admin_surfaces_visible(is_tauri_host());
    let nav_current = move |href: &'static str, nested: bool| {
        let location = location.clone();
        Signal::derive(move || tab_current(&location.pathname.get(), href, nested))
    };
    view! {
        <SidebarGroup>
            <SidebarGroupLabel>{move || t!(i18n, admin.title)}</SidebarGroupLabel>
            <SidebarNavList>
                <SidebarRow
                    href="/admin"
                    icon=Icon::LayoutDashboard
                    label=move || t_string!(i18n, admin.nav_overview).to_owned()
                    current=nav_current("/admin", false)
                />
                {show_server_only.then(|| view! {
                    <SidebarRow
                        href="/admin/people"
                        icon=Icon::Users
                        label=move || t_string!(i18n, admin.nav_people).to_owned()
                        current=nav_current("/admin/people", false)
                    />
                })}
                <SidebarRow
                    href="/admin/boundaries"
                    icon=Icon::Shield
                    label=move || t_string!(i18n, boundaries.title).to_owned()
                    current=nav_current("/admin/boundaries", false)
                />
                <SidebarRow
                    href="/admin/credentials"
                    icon=Icon::Key
                    label=move || t_string!(i18n, credentials.title).to_owned()
                    current=nav_current("/admin/credentials", false)
                />
                <SidebarRow
                    href="/admin/plugins"
                    icon=Icon::Plug
                    label=move || t_string!(i18n, plugins.title).to_owned()
                    current=nav_current("/admin/plugins", true)
                />
                <SidebarRow
                    href="/admin/skills"
                    icon=Icon::FileText
                    label=move || t_string!(i18n, skills.deployment_title).to_owned()
                    current=nav_current("/admin/skills", false)
                />
                <SidebarRow
                    href="/admin/computers"
                    icon=Icon::Monitor
                    label=move || t_string!(i18n, computer.admin_title).to_owned()
                    current=nav_current("/admin/computers", false)
                />
                <SidebarRow
                    href="/admin/components"
                    icon=Icon::LayoutGrid
                    label=move || t_string!(i18n, admin.nav_components).to_owned()
                    current=nav_current("/admin/components", true)
                />
                {show_server_only.then(|| view! {
                    <SidebarRow
                        href="/admin/identity-providers"
                        icon=Icon::Landmark
                        label=move || t_string!(i18n, admin.nav_identity_providers).to_owned()
                        current=nav_current("/admin/identity-providers", false)
                    />
                    <SidebarRow
                        href="/admin/audit"
                        icon=Icon::ScrollText
                        label=move || t_string!(i18n, admin.nav_audit).to_owned()
                        current=nav_current("/admin/audit", false)
                    />
                })}
                <SidebarRow
                    href="/admin/playground"
                    icon=Icon::Code
                    label=move || t_string!(i18n, admin.playground_title).to_owned()
                    current=nav_current("/admin/playground", false)
                />
            </SidebarNavList>
        </SidebarGroup>
    }
}

#[component]
fn MobilePrimaryNav() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let account = use_shell_account();
    let loc_chat = location.clone();
    let loc_approvals = location.clone();
    let loc_agents = location.clone();
    let loc_caps = location.clone();
    let loc_settings = location.clone();
    let loc_admin = location;
    view! {
        <SidebarNavList>
            <SidebarRow
                href="/"
                icon=Icon::MessageSquareText
                label=move || t_string!(i18n, shell.nav_workbench).to_owned()
                current=Signal::derive(move || is_workbench_route(&loc_chat.pathname.get()))
            />
            <SidebarRow
                href="/approvals"
                icon=Icon::Inbox
                label=move || t_string!(i18n, admin.nav_approvals).to_owned()
                current=Signal::derive(move || tab_current(&loc_approvals.pathname.get(), "/approvals", true))
            />
            <SidebarRow
                href="/agents"
                icon=Icon::Sparkles
                label=move || t_string!(i18n, shell.nav_agents).to_owned()
                current=Signal::derive(move || tab_current(&loc_agents.pathname.get(), "/agents", true))
            />
            <SidebarRow
                href="/skills"
                icon=Icon::Blocks
                label=move || t_string!(i18n, shell.nav_capabilities).to_owned()
                current=Signal::derive(move || is_capabilities_route(&loc_caps.pathname.get()))
            />
            <SidebarRow
                href="/settings"
                icon=Icon::Settings
                label=move || t_string!(i18n, shell.nav_settings).to_owned()
                current=Signal::derive(move || {
                    let path = loc_settings.pathname.get();
                    tab_current(&path, "/settings", true) && !is_capabilities_route(&path)
                })
            />
            <Show when=move || account.admin_visible.get()>
                <SidebarRow
                    href="/admin"
                    icon=Icon::ShieldCheck
                    label=move || t_string!(i18n, shell.nav_admin).to_owned()
                    current=Signal::derive(move || tab_current(&loc_admin.pathname.get(), "/admin", true))
                />
            </Show>
        </SidebarNavList>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidebar_mode_routes_all_four_families() {
        assert_eq!(sidebar_mode("/"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/bot"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/channel/new"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/channel/c1"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/approvals"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/agents"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/skills"), SidebarMode::Capabilities);
        assert_eq!(sidebar_mode("/settings/memory"), SidebarMode::Capabilities);
        assert_eq!(sidebar_mode("/settings"), SidebarMode::Settings);
        assert_eq!(sidebar_mode("/settings/models"), SidebarMode::Settings);
        assert_eq!(
            sidebar_mode("/settings/connected-accounts"),
            SidebarMode::Capabilities
        );
        assert_eq!(
            sidebar_mode("/settings/connected-accounts/github"),
            SidebarMode::Capabilities
        );
        assert_eq!(sidebar_mode("/admin"), SidebarMode::Admin);
        assert_eq!(sidebar_mode("/admin/plugins/a/tools/b"), SidebarMode::Admin);
    }
}
