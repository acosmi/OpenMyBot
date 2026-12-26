//! Pathless root and four-zone flush authenticated application layouts.

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::use_location;

use crate::features::bot_threads::{BotWork, use_bot_work};
use crate::features::computer::workspace::{
    WorkbenchPane, WorkspaceControls, install_workbench_geometry, install_workbench_route_policy,
    is_workbench_route,
};
use crate::features::layout::tab_current;
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::preferences::provide_ui_preferences;
use crate::primitives::{
    IconSize, IconView, Sidebar, SidebarProvider, SidebarTrigger, use_sidebar,
};
use crate::shell::AppSidebar;
use crate::shell::app_sidebar::{
    AccountMenu, ShellAccount, is_capabilities_route, use_shell_account,
};
use crate::shell::onboarding::{OnboardingControl, OnboardingModal, use_onboarding};

/// The mounted page's title for the top bar, as segments read left to right
/// (for example the assistant, then the conversation).
#[derive(Clone, Copy)]
pub(crate) struct ShellTitle(RwSignal<Vec<String>>);

/// Declare the mounted page's top-bar title. Every route sets one, so the next page's title
/// replaces this one without a cleanup step.
pub(crate) fn set_shell_title(segments: impl Fn() -> Vec<String> + 'static) {
    let title = expect_context::<ShellTitle>().0;
    Effect::new(move |_| title.set(segments()));
}

/// Root layout shared by sign-in and every authenticated route.
#[component]
pub fn RootLayout(children: Children) -> impl IntoView {
    view! {
        <div class="ob-root-layout" data-layout="root">
            {children()}
        </div>
    }
}

/// One-viewport four-zone authenticated application shell with independently scrolling panes.
#[component]
pub fn AppLayout(children: Children) -> impl IntoView {
    let i18n = use_i18n();
    provide_ui_preferences(i18n);
    crate::features::agents::AgentDirectory::provide();
    crate::features::agents::NewBotModalControl::provide();
    BotWork::provide();
    crate::features::channels::thread_history_deletion::ThreadHistoryDeletionControl::provide();
    ShellAccount::provide();
    OnboardingControl::provide();
    provide_context(ShellTitle(RwSignal::new(Vec::new())));

    let controls = WorkspaceControls::new();
    provide_context(controls);
    let workbench_body = NodeRef::<leptos::html::Div>::new();
    install_workbench_geometry(workbench_body, controls);

    let work = use_bot_work();
    let has_existing_bot_thread = Signal::derive(move || {
        work.thread
            .with(|thread| thread.as_ref().is_some_and(|open| !open.fresh))
    });
    install_workbench_route_policy(controls, has_existing_bot_thread);

    let location = use_location();
    let workbench_route = Signal::derive(move || is_workbench_route(&location.pathname.get()));
    let collapsed = RwSignal::new(false);

    view! {
        <a class="ob-skip-link" href="#main-content">
            {move || t!(i18n, shell.skip_to_content)}
        </a>
        <SidebarProvider
            id="app-sidebar".to_owned()
            collapsed
            aria_label=move || t_string!(i18n, shell.sidebar_mobile_title).to_owned()
            mobile_title=move || t_string!(i18n, shell.sidebar_mobile_title).to_owned()
            mobile_description=move || t_string!(i18n, shell.sidebar_mobile_description).to_owned()
        >
            <div class="ob-app-shell" data-layout="app">
                <IconRail />
                <Sidebar>
                    <AppSidebar />
                </Sidebar>
                <div class="ob-workbench-body" node_ref=workbench_body>
                    <div class="ob-app-stage">
                        <header
                            class="ob-shell-topbar"
                            on:mousedown=crate::api::desktop_chrome::start_drag
                        >
                            <SidebarTrigger
                                aria_label=move || t_string!(i18n, shell.sidebar_toggle).to_owned()
                            />
                            <ShellContext />
                            <Show when=move || {
                                workbench_route.get() && !(controls.wide.get() && controls.open.get())
                            }>
                                <div class="ob-workspace-tools">
                                    <button
                                        id="workspace-open"
                                        type="button"
                                        class="ob-pane-icon-btn"
                                        aria-label=move || t_string!(i18n, shell.toggle_third_pane).to_owned()
                                        title=move || t_string!(i18n, shell.toggle_third_pane).to_owned()
                                        aria-controls="run-workspace-panel"
                                        aria-expanded=move || controls.open.get().to_string()
                                        on:click=move |_| controls.toggle()
                                    >
                                        <IconView icon=Icon::PanelRight size=IconSize::Inline />
                                    </button>
                                </div>
                            </Show>
                        </header>
                        <main id="main-content" class="ob-main" tabindex="-1">
                            {children()}
                        </main>
                    </div>
                    <WorkbenchPane is_workbench_route=workbench_route />
                </div>
            </div>
            <crate::features::agents::NewBotModal />
            <crate::features::channels::thread_history_deletion::ThreadHistoryDeletionDialog />
            <OnboardingModal />
            <crate::local_confirmation::LocalConfirmationDialog />
        </SidebarProvider>
    }
}

/// Zone 1 primary function rail: fixed top-level Wrok Bot workspaces and account popover.
#[component]
fn IconRail() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let sidebar = use_sidebar();
    let account = use_shell_account();
    let onboarding = use_onboarding();
    let loc_chat = location.clone();
    let loc_approvals = location.clone();
    let loc_agents = location.clone();
    let loc_caps = location.clone();
    let loc_settings = location.clone();
    let loc_admin = location;

    view! {
        <nav
            class="ob-icon-rail"
            aria-label=move || t_string!(i18n, shell.rail_label).to_owned()
            on:mousedown=crate::api::desktop_chrome::start_drag
        >
            <a
                class="ob-rail-control"
                href="/"
                aria-label=move || t_string!(i18n, shell.nav_workbench).to_owned()
                title=move || t_string!(i18n, shell.nav_workbench).to_owned()
                aria-current=move || is_workbench_route(&loc_chat.pathname.get()).then_some("page")
            >
                <IconView icon=Icon::MessageSquareText size=IconSize::Navigation />
            </a>
            <a
                class="ob-rail-control"
                href="/approvals"
                aria-label=move || t_string!(i18n, admin.nav_approvals).to_owned()
                title=move || t_string!(i18n, admin.nav_approvals).to_owned()
                aria-current=move || tab_current(&loc_approvals.pathname.get(), "/approvals", true).then_some("page")
            >
                <IconView icon=Icon::Inbox size=IconSize::Navigation />
            </a>
            <a
                class="ob-rail-control"
                href="/agents"
                aria-label=move || t_string!(i18n, shell.nav_agents).to_owned()
                title=move || t_string!(i18n, shell.nav_agents).to_owned()
                aria-current=move || tab_current(&loc_agents.pathname.get(), "/agents", true).then_some("page")
            >
                <IconView icon=Icon::Sparkles size=IconSize::Navigation />
            </a>
            <a
                class="ob-rail-control"
                href="/skills"
                aria-label=move || t_string!(i18n, shell.nav_capabilities).to_owned()
                title=move || t_string!(i18n, shell.nav_capabilities).to_owned()
                aria-current=move || {
                    is_capabilities_route(&loc_caps.pathname.get()).then_some("page")
                }
            >
                <IconView icon=Icon::Blocks size=IconSize::Navigation />
            </a>
            <div class="ob-rail-footer">
                <button
                    id="rail-onboarding-trigger"
                    type="button"
                    class="ob-rail-control"
                    aria-label=move || t_string!(i18n, onboarding.open_guide).to_owned()
                    title=move || t_string!(i18n, onboarding.open_guide).to_owned()
                    on:click=move |_| onboarding.open_guide()
                >
                    <IconView icon=Icon::Info size=IconSize::Navigation />
                </button>
                <a
                    class="ob-rail-control"
                    href="/settings"
                    aria-label=move || t_string!(i18n, shell.nav_settings).to_owned()
                    title=move || t_string!(i18n, shell.nav_settings).to_owned()
                    aria-current=move || {
                        let path = loc_settings.pathname.get();
                        (tab_current(&path, "/settings", true) && !is_capabilities_route(&path))
                            .then_some("page")
                    }
                >
                    <IconView icon=Icon::Settings size=IconSize::Navigation />
                </a>
                <Show when=move || account.admin_visible.get()>
                    <a
                        class="ob-rail-control"
                        href="/admin"
                        aria-label=move || t_string!(i18n, shell.nav_admin).to_owned()
                        title=move || t_string!(i18n, shell.nav_admin).to_owned()
                        aria-current=move || tab_current(&loc_admin.pathname.get(), "/admin", true).then_some("page")
                    >
                        <IconView icon=Icon::ShieldCheck size=IconSize::Navigation />
                    </a>
                </Show>
                <Show when=move || sidebar.state() == "rail">
                    <AccountMenu compact_rail=true />
                </Show>
            </div>
        </nav>
    }
}

/// The page title in the top bar and the browser tab. The top-bar title is plain text, so dragging
/// the window from it keeps working.
#[component]
fn ShellContext() -> impl IntoView {
    let title = expect_context::<ShellTitle>().0;
    view! {
        <Title text=move || title.with(|segments| {
            if segments.is_empty() {
                "Wrok Bot".to_owned()
            } else {
                format!("{} — Wrok Bot", segments.join(" / "))
            }
        }) />
        <div class="ob-shell-identity">
            <span class="ob-shell-breadcrumb">{move || title.get().join(" / ")}</span>
        </div>
    }
}
