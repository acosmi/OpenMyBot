//! Zone 2 context-aware sidebar: static brand header + single collapse trigger, switching
//! across 2 stable route-driven modes (Chat / unified Settings+Admin), with a mobile Sheet
//! footer synchronized with the customizable Tool Rail (`UI spec v5.3`).

pub(crate) mod account;
mod assistants;
mod channels;

use leptos::prelude::*;
use leptos_router::hooks::use_location;

use crate::api::desktop_transport::is_tauri_host;
use crate::features::admin::server_only_admin_surfaces_visible;
use crate::features::agents::use_new_bot_modal;
use crate::features::computer::workspace::is_workbench_route;
use crate::features::layout::tab_current;
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    BrandMark, BrandWordmark, IconSize, IconView, Input, InputType, SidebarContent, SidebarFooter,
    SidebarGroup, SidebarGroupLabel, SidebarHeader, SidebarNavList, SidebarRow, SidebarTrigger,
    SidebarViewport, use_sidebar,
};
use crate::shell::layout::{rail_gear_is_current, use_rail_shortcuts, visible_rail_shortcuts};

pub(crate) use self::account::{AccountMenu, ShellAccount, use_shell_account};
use self::assistants::SidebarAssistants;
use self::channels::SidebarChannels;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SidebarMode {
    Chat,
    SettingsAdmin,
}

fn sidebar_mode(pathname: &str) -> SidebarMode {
    if tab_current(pathname, "/settings", true) || tab_current(pathname, "/admin", true) {
        SidebarMode::SettingsAdmin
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
    let is_compact = Signal::derive(move || sidebar.viewport() == SidebarViewport::Compact);
    let account = use_shell_account();
    let new_bot_modal = use_new_bot_modal();
    let search_open = RwSignal::new(false);
    let search = RwSignal::new(String::new());
    let show_archived = RwSignal::new(false);
    let is_desktop = is_tauri_host();
    let show_channels = !is_desktop;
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
                // Keep Chat mode mounted (hidden on Settings/Admin mode) so the live channel socket
                // (on Server Web) and expanded Bot chevrons persist across route navigation.
                <div class="ob-sidebar-group" hidden=move || mode.get() != SidebarMode::Chat>
                    <div class="ob-sidebar-top-actions">
                        {if is_desktop {
                            view! {
                                <button
                                    type="button"
                                    class="ob-sidebar-new-btn"
                                    on:click=move |_| new_bot_modal.open()
                                >
                                    <IconView icon=Icon::Plus size=IconSize::Inline />
                                    <span>{move || t_string!(i18n, shell.new_bot)}</span>
                                </button>
                            }
                            .into_any()
                        } else {
                            view! {
                                <a class="ob-sidebar-new-btn" href="/">
                                    <IconView icon=Icon::Plus size=IconSize::Inline />
                                    <span>{move || t_string!(i18n, shell.nav_chat)}</span>
                                </a>
                            }
                            .into_any()
                        }}
                        <button
                            class="ob-sidebar-search-toggle"
                            type="button"
                            aria-label=move || t_string!(i18n, shell.search_toggle).to_owned()
                            aria-expanded=move || search_open.get().to_string()
                            aria-controls="sidebar-search-panel"
                            on:click=move |_| {
                                let next = !search_open.get_untracked();
                                search_open.set(next);
                                if !next {
                                    search.set(String::new());
                                    show_archived.set(false);
                                }
                            }
                        >
                            <IconView icon=Icon::Search size=IconSize::Inline />
                        </button>
                    </div>
                    <div
                        id="sidebar-search-panel"
                        class="ob-sidebar-search-panel"
                        hidden=move || !search_open.get()
                    >
                        <Input
                            value=search
                            input_type=InputType::Search
                            aria_label=move || t_string!(i18n, channels.search_label).to_owned()
                            placeholder=move || t_string!(i18n, channels.search_placeholder)
                        />
                        {is_desktop.then(|| view! {
                            <button
                                type="button"
                                class="ob-sidebar-new-btn ob-sidebar-archive-toggle"
                                aria-pressed=move || show_archived.get().to_string()
                                on:click=move |_| show_archived.update(|v| *v = !*v)
                            >
                                <IconView icon=Icon::Archive size=IconSize::Inline />
                                <span>{move || t!(i18n, shell.archived_bots)}</span>
                            </button>
                        })}
                    </div>
                    <SidebarAssistants search show_archived />
                    {show_channels.then(|| view! { <SidebarChannels search /> })}
                </div>

                <Show when=move || mode.get() == SidebarMode::SettingsAdmin>
                    <SettingsNav />
                    <Show when=move || account.admin_visible.get()>
                        <AdminNav />
                    </Show>
                </Show>
            </SidebarContent>
            <SidebarFooter>
                <Show when=move || is_compact.get()>
                    <MobilePrimaryNav />
                </Show>
                <AccountMenu compact_rail=false />
            </SidebarFooter>
        </div>
        <Show when=move || !is_compact.get()>
            <crate::shell::layout_widths::PaneResizeHandle
                side=crate::shell::layout_widths::ResizeSide::Sidebar
                aria_label=move || t_string!(i18n, shell.resize_sidebar).to_owned()
            />
        </Show>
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
    let shortcuts = use_rail_shortcuts();
    let is_desktop = is_tauri_host();
    let visible = Signal::derive(move || {
        visible_rail_shortcuts(
            &shortcuts.shortcuts.get(),
            account.admin_visible.get(),
            is_desktop,
        )
    });
    let loc_chat = location.clone();
    let loc_gear = location.clone();
    view! {
        <SidebarNavList>
            <SidebarRow
                href="/"
                icon=Icon::MessageSquareText
                label=move || t_string!(i18n, shell.nav_workbench).to_owned()
                current=Signal::derive(move || is_workbench_route(&loc_chat.pathname.get()))
            />
            <For
                each=move || visible.get()
                key=|id| id.id()
                children=move |id| {
                    let loc = location.clone();
                    view! {
                        <SidebarRow
                            href=id.href()
                            icon=id.icon()
                            label=move || id.label(i18n.get_locale()).to_owned()
                            current=Signal::derive(move || id.is_current(&loc.pathname.get()))
                        />
                    }
                }
            />
            <SidebarRow
                href="/settings"
                icon=Icon::Settings
                label=move || t_string!(i18n, shell.nav_settings_admin).to_owned()
                current=Signal::derive(move || {
                    rail_gear_is_current(&loc_gear.pathname.get(), &visible.get())
                })
            />
        </SidebarNavList>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidebar_mode_routes_two_stable_families() {
        assert_eq!(sidebar_mode("/"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/bot"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/channel/new"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/channel/c1"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/approvals"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/agents"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/skills"), SidebarMode::Chat);
        assert_eq!(sidebar_mode("/settings"), SidebarMode::SettingsAdmin);
        assert_eq!(sidebar_mode("/settings/models"), SidebarMode::SettingsAdmin);
        assert_eq!(sidebar_mode("/settings/memory"), SidebarMode::SettingsAdmin);
        assert_eq!(
            sidebar_mode("/settings/connected-accounts"),
            SidebarMode::SettingsAdmin
        );
        assert_eq!(
            sidebar_mode("/settings/connected-accounts/github"),
            SidebarMode::SettingsAdmin
        );
        assert_eq!(sidebar_mode("/admin"), SidebarMode::SettingsAdmin);
        assert_eq!(
            sidebar_mode("/admin/plugins/a/tools/b"),
            SidebarMode::SettingsAdmin
        );
    }
}
