//! Shared Server Web/Desktop Leptos application shell and route root.

use leptos::prelude::*;
use leptos_meta::{Title, provide_meta_context};
use leptos_router::components::{Route, Router, Routes};
use leptos_router::path;

use crate::features::admin::{
    AdminAuditPage, AdminBoundariesPage, AdminCredentialsPage, AdminHomePage,
    AdminIdentityProvidersPage, AdminPeoplePage, AdminPluginsPage, AdminShell,
    SandboxPlaygroundPage, ServerOnlyAdminSurface, desktop_admin_unavailable_view,
    server_only_admin_surfaces_visible,
};
use crate::features::agents::AgentsPage;
use crate::features::approvals::ApprovalPage;
use crate::features::channels::{ChannelDetailPage, ChannelNewPage};
use crate::features::memory::MemoryPage;
use crate::features::settings::{
    ComponentGalleryDetailPage, ComponentsGalleryPage, ConnectedAccountDetailPage,
    ConnectedAccountsPage, ModelServicesPage, SettingsPage, SettingsShell,
};
use crate::features::skills::{DeploymentSkillsPage, PersonalSkillsPage};
use crate::i18n::{I18nContextProvider, t, t_string, use_i18n};
use crate::shell::{
    AdminComponentDetailPage, AdminComponentsPage, AppLayout, AuthenticatedBoundary, BotChatPage,
    HomePage, RootLayout,
};

/// Single CSR application root used by both supported hosts.
#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();
    crate::locale_policy::provide_startup_locale();
    view! {
        <I18nContextProvider set_lang_attr_on_html=true enable_cookie=false>
            <Title text="Wrok Bot" />
            <Router>
                <RootLayout>
                    <AuthenticatedBoundary>
                        <AuthenticatedWorkspace />
                    </AuthenticatedBoundary>
                </RootLayout>
            </Router>
        </I18nContextProvider>
    }
}

/// Authenticated-mount-owned projections cannot survive a session boundary or accept its late reads.
#[component]
fn AuthenticatedWorkspace() -> impl IntoView {
    provide_context(crate::local_confirmation::LocalConfirmationControl::new());
    provide_context(crate::configuration_writes::ConfigurationWrites::new());
    provide_context(crate::features::channels::run_observation::ObservedRunDirectory::new());
    provide_context(crate::features::approvals::ToolApprovalActions::new());
    provide_context(crate::features::approvals::attention::ComponentDecisionActions::new());
    provide_context(crate::features::approvals::attention::RemoteInterruptActions::new());
    provide_context(crate::features::admin::plugins::PluginActions::new());
    provide_context(crate::features::memory::remember::RememberActions::new());
    provide_context(crate::features::channels::artifacts::ArtifactActions::new());
    let model_actions = crate::features::settings::models::ModelActions::new();
    provide_context(model_actions);
    provide_context(crate::runtime_capabilities::RuntimeCapabilitiesDirectory::new(model_actions));
    provide_context(
        crate::features::channels::composer::models::ModelDirectory::new(model_actions),
    );
    provide_context(
        crate::features::channels::composer::model_intents::RunSubmissionActions::new(),
    );
    view! {
        <AppLayout>
            <crate::configuration_writes::ConfigurationWriteNotice />
            <crate::features::channels::artifacts::ArtifactUnknownNotice />
            <AppRoutes />
        </AppLayout>
    }
}

#[component]
fn AppRoutes() -> impl IntoView {
    #[cfg(feature = "design-gallery")]
    {
        view! {
            <Routes fallback=NotFound>
                <Route path=path!("/_design") view=crate::design_gallery::DesignGallery />
                <Route path=path!("/") view=HomePage />
                <Route path=path!("/approvals") view=ApprovalPage />
                <Route path=path!("/agents") view=AgentsPage />
                <Route path=path!("/skills") view=PersonalSkillsPage />
                <Route path=path!("/admin/skills") view=AdminSkillsRoute />
                <Route path=path!("/admin/computers") view=AdminComputersRoute />
                <Route path=path!("/bot") view=BotChatPage />
                <Route path=path!("/admin") view=AdminHomeRoute />
                <Route path=path!("/admin/audit") view=AdminAuditRoute />
                <Route path=path!("/admin/boundaries") view=AdminBoundariesRoute />
                <Route path=path!("/admin/components/:name") view=AdminComponentDetailRoute />
                <Route path=path!("/admin/components") view=AdminComponentsRoute />
                <Route path=path!("/admin/identity-providers") view=AdminIdentityProvidersRoute />
                <Route path=path!("/admin/credentials") view=AdminCredentialsRoute />
                <Route path=path!("/admin/people") view=AdminPeopleRoute />
                <Route path=path!("/admin/playground") view=AdminPlaygroundRoute />
                <Route path=path!("/admin/plugins/:key/tools/:tool") view=AdminPluginsRoute />
                <Route path=path!("/admin/plugins/:key") view=AdminPluginsRoute />
                <Route path=path!("/admin/plugins") view=AdminPluginsRoute />
                <Route path=path!("/channel/new") view=ChannelNewPage />
                <Route path=path!("/channel/:channel_id") view=ChannelDetailPage />
                <Route path=path!("/settings/connected-accounts/:server_id") view=SettingsConnectedAccountDetailRoute />
                <Route path=path!("/settings/connected-accounts") view=SettingsConnectedAccountsRoute />
                <Route path=path!("/settings/components-gallery/:name") view=SettingsComponentGalleryDetailRoute />
                <Route path=path!("/settings/components-gallery") view=SettingsComponentsGalleryRoute />
                <Route path=path!("/settings/memory") view=SettingsMemoryRoute />
                <Route path=path!("/settings/models") view=SettingsModelsRoute />
                <Route path=path!("/settings") view=SettingsPreferencesRoute />
            </Routes>
        }
    }
    #[cfg(not(feature = "design-gallery"))]
    {
        view! {
            <Routes fallback=NotFound>
                <Route path=path!("/") view=HomePage />
                <Route path=path!("/approvals") view=ApprovalPage />
                <Route path=path!("/agents") view=AgentsPage />
                <Route path=path!("/skills") view=PersonalSkillsPage />
                <Route path=path!("/admin/skills") view=AdminSkillsRoute />
                <Route path=path!("/admin/computers") view=AdminComputersRoute />
                <Route path=path!("/bot") view=BotChatPage />
                <Route path=path!("/admin") view=AdminHomeRoute />
                <Route path=path!("/admin/audit") view=AdminAuditRoute />
                <Route path=path!("/admin/boundaries") view=AdminBoundariesRoute />
                <Route path=path!("/admin/components/:name") view=AdminComponentDetailRoute />
                <Route path=path!("/admin/components") view=AdminComponentsRoute />
                <Route path=path!("/admin/identity-providers") view=AdminIdentityProvidersRoute />
                <Route path=path!("/admin/credentials") view=AdminCredentialsRoute />
                <Route path=path!("/admin/people") view=AdminPeopleRoute />
                <Route path=path!("/admin/playground") view=AdminPlaygroundRoute />
                <Route path=path!("/admin/plugins/:key/tools/:tool") view=AdminPluginsRoute />
                <Route path=path!("/admin/plugins/:key") view=AdminPluginsRoute />
                <Route path=path!("/admin/plugins") view=AdminPluginsRoute />
                <Route path=path!("/channel/new") view=ChannelNewPage />
                <Route path=path!("/channel/:channel_id") view=ChannelDetailPage />
                <Route path=path!("/settings/connected-accounts/:server_id") view=SettingsConnectedAccountDetailRoute />
                <Route path=path!("/settings/connected-accounts") view=SettingsConnectedAccountsRoute />
                <Route path=path!("/settings/components-gallery/:name") view=SettingsComponentGalleryDetailRoute />
                <Route path=path!("/settings/components-gallery") view=SettingsComponentsGalleryRoute />
                <Route path=path!("/settings/memory") view=SettingsMemoryRoute />
                <Route path=path!("/settings/models") view=SettingsModelsRoute />
                <Route path=path!("/settings") view=SettingsPreferencesRoute />
            </Routes>
        }
    }
}

#[component]
fn AdminCredentialsRoute() -> impl IntoView {
    view! { <AdminShell><AdminCredentialsPage /></AdminShell> }.into_any()
}

#[component]
fn AdminPluginsRoute() -> impl IntoView {
    view! { <AdminShell><AdminPluginsPage /></AdminShell> }.into_any()
}

#[component]
fn AdminHomeRoute() -> impl IntoView {
    view! { <AdminShell><AdminHomePage /></AdminShell> }.into_any()
}

#[component]
fn AdminAuditRoute() -> impl IntoView {
    server_only_admin_route(ServerOnlyAdminSurface::Audit, || {
        view! { <AdminAuditPage /> }.into_any()
    })
}

#[component]
fn AdminBoundariesRoute() -> impl IntoView {
    server_only_admin_route(ServerOnlyAdminSurface::Boundaries, || {
        view! { <AdminBoundariesPage /> }.into_any()
    })
}

#[component]
fn AdminComponentsRoute() -> impl IntoView {
    view! { <AdminShell><AdminComponentsPage /></AdminShell> }.into_any()
}

#[component]
fn AdminComponentDetailRoute() -> impl IntoView {
    view! { <AdminShell><AdminComponentDetailPage /></AdminShell> }.into_any()
}

#[component]
fn AdminIdentityProvidersRoute() -> impl IntoView {
    server_only_admin_route(ServerOnlyAdminSurface::IdentityProviders, || {
        view! { <AdminIdentityProvidersPage /> }.into_any()
    })
}

#[component]
fn AdminPeopleRoute() -> impl IntoView {
    server_only_admin_route(ServerOnlyAdminSurface::People, || {
        view! { <AdminPeoplePage /> }.into_any()
    })
}

fn server_only_admin_route(surface: ServerOnlyAdminSurface, render: fn() -> AnyView) -> AnyView {
    view! {
        <AdminShell>
            {move || {
                if server_only_admin_surfaces_visible(crate::api::desktop_transport::is_tauri_host())
                {
                    render()
                } else {
                    desktop_admin_unavailable_view(surface)
                }
            }}
        </AdminShell>
    }
    .into_any()
}

#[component]
fn AdminPlaygroundRoute() -> impl IntoView {
    view! { <AdminShell><SandboxPlaygroundPage /></AdminShell> }.into_any()
}

#[component]
fn SettingsPreferencesRoute() -> impl IntoView {
    view! {
        <SettingsShell>
            <SettingsPage />
        </SettingsShell>
    }
    .into_any()
}

#[component]
fn SettingsModelsRoute() -> impl IntoView {
    view! { <SettingsShell><ModelServicesPage/></SettingsShell> }.into_any()
}

#[component]
fn SettingsMemoryRoute() -> impl IntoView {
    view! {
        <SettingsShell>
            <MemoryPage />
        </SettingsShell>
    }
    .into_any()
}

#[component]
fn SettingsConnectedAccountsRoute() -> impl IntoView {
    view! {
        <SettingsShell>
            <ConnectedAccountsPage />
        </SettingsShell>
    }
    .into_any()
}

#[component]
fn SettingsConnectedAccountDetailRoute() -> impl IntoView {
    view! {
        <SettingsShell>
            <ConnectedAccountDetailPage />
        </SettingsShell>
    }
    .into_any()
}

#[component]
fn SettingsComponentsGalleryRoute() -> impl IntoView {
    view! {
        <SettingsShell>
            <ComponentsGalleryPage />
        </SettingsShell>
    }
    .into_any()
}

#[component]
fn SettingsComponentGalleryDetailRoute() -> impl IntoView {
    view! {
        <SettingsShell>
            <ComponentGalleryDetailPage />
        </SettingsShell>
    }
    .into_any()
}

#[component]
fn NotFound() -> impl IntoView {
    let i18n = use_i18n();
    crate::shell::layout::set_shell_title(move || {
        vec![t_string!(i18n, errors.not_found_title).to_owned()]
    });
    view! {
        <section class="ob-page">
            <h1 class="ob-page-title">{move || t!(i18n, errors.not_found_title)}</h1>
            <p class="ob-page-intro">{move || t!(i18n, errors.not_found_body)}</p>
        </section>
    }
    .into_any()
}

#[component]
fn AdminSkillsRoute() -> impl IntoView {
    view! { <AdminShell><DeploymentSkillsPage /></AdminShell> }.into_any()
}

#[component]
fn AdminComputersRoute() -> impl IntoView {
    view! { <AdminShell><crate::features::computer::admin::AdminComputersPage/></AdminShell> }
        .into_any()
}
