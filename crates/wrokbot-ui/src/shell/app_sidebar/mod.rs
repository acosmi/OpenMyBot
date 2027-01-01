//! Zone 2 persistent Bot/Chat sidebar: text-only brand wordmark + sleek collapse trigger,
//! live Bot roster (and Channels on Server Web only; zero channels on Desktop), and bottom
//! Account Card (`D6`, `D8`, `D9`). Settings & Admin navigation lives inside the D8 modal dialog.

pub(crate) mod account;
mod assistants;
mod channels;

use leptos::prelude::*;
use leptos_router::hooks::use_location;

use crate::api::desktop_transport::is_tauri_host;
use crate::features::agents::use_new_bot_modal;
use crate::features::computer::workspace::is_workbench_route;
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    BrandWordmark, IconSize, IconView, Input, InputType, SidebarContent, SidebarFooter,
    SidebarHeader, SidebarNavList, SidebarRow, SidebarTrigger, SidebarViewport, use_sidebar,
};
use crate::shell::layout::{rail_gear_is_current, use_rail_shortcuts, visible_rail_shortcuts};

pub(crate) use self::account::{AccountMenu, ShellAccount, use_shell_account};
#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(not(target_arch = "wasm32"), allow(unused_imports))]
pub(crate) use self::account::{
    account_bridge_usage_allowed, gateway_connection_operable, primary_gateway_connection,
    resolve_bridge_usage_target,
};
#[cfg(target_arch = "wasm32")]
pub(crate) use self::account::{
    gateway_summary_rows, render_bridge_usage_body, render_usage_ring_rows,
};
use self::assistants::SidebarAssistants;
use self::channels::SidebarChannels;

/// Production Zone 2 sidebar composition (always mounted in Chat/Bot mode; never replaced by Settings).
#[component]
pub fn AppSidebar() -> impl IntoView {
    let i18n = use_i18n();
    let sidebar = use_sidebar();
    let is_compact = Signal::derive(move || sidebar.viewport() == SidebarViewport::Compact);
    let new_bot_modal = use_new_bot_modal();
    let search_open = RwSignal::new(false);
    let search = RwSignal::new(String::new());
    let show_archived = RwSignal::new(false);
    let is_desktop = is_tauri_host();
    let show_channels = !is_desktop;

    view! {
        <SidebarHeader>
            <a
                class="ob-sidebar-brand"
                href="/"
                aria-label=move || t_string!(i18n, common.app_name).to_owned()
            >
                <BrandWordmark />
            </a>
            <SidebarTrigger
                secondary=true
                aria_label=move || t_string!(i18n, shell.sidebar_toggle).to_owned()
            />
        </SidebarHeader>
        <div class="ob-sidebar-card">
            <SidebarContent>
                <div class="ob-sidebar-group">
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
