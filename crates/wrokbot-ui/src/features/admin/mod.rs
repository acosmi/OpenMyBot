//! Administrator-only product surfaces.

use leptos::prelude::*;

use crate::features::layout::{PageEmpty, PageHeader, PageShell, PageWidth};
use crate::i18n::{t, t_string, use_i18n};

pub mod audit;
pub mod boundaries;
pub mod credentials;
pub mod home;
pub mod identity_providers;
pub mod people;
pub mod playground;
pub mod plugins;
pub mod shell;

pub use audit::AdminAuditPage;
pub use boundaries::AdminBoundariesPage;
pub use credentials::AdminCredentialsPage;
pub use home::AdminHomePage;
pub use identity_providers::AdminIdentityProvidersPage;
pub use people::AdminPeoplePage;
pub use playground::SandboxPlaygroundPage;
pub use plugins::AdminPluginsPage;
pub use shell::AdminShell;

/// Server-only multi-tenant and policy admin destinations hidden in Desktop local mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServerOnlyAdminSurface {
    People,
    Boundaries,
    IdentityProviders,
    Audit,
}

impl ServerOnlyAdminSurface {
    const fn heading_id(self) -> &'static str {
        match self {
            Self::People => "admin-people-desktop-unavailable",
            Self::Boundaries => "admin-boundaries-desktop-unavailable",
            Self::IdentityProviders => "admin-identity-providers-desktop-unavailable",
            Self::Audit => "admin-audit-desktop-unavailable",
        }
    }

    fn title(self, i18n: leptos_i18n::I18nContext<crate::i18n::Locale>) -> String {
        match self {
            Self::People => t_string!(i18n, admin.nav_people).to_owned(),
            Self::Boundaries => t_string!(i18n, boundaries.title).to_owned(),
            Self::IdentityProviders => t_string!(i18n, admin.nav_identity_providers).to_owned(),
            Self::Audit => t_string!(i18n, admin.nav_audit).to_owned(),
        }
    }
}

/// Returns whether Server-only multi-tenant and policy admin destinations
/// (`/admin/people`, `/admin/boundaries`, `/admin/identity-providers`, `/admin/audit`)
/// are enabled for the active host.
pub(crate) const fn server_only_admin_surfaces_visible(is_tauri_host: bool) -> bool {
    !is_tauri_host
}

/// Honest Desktop direct-navigation fallback for Server-only admin routes.
/// Avoids mounting the Server-only page or firing unmounted `/api/*` probes.
pub(crate) fn desktop_admin_unavailable_view(surface: ServerOnlyAdminSurface) -> AnyView {
    let i18n = use_i18n();
    view! {
        <PageShell width=PageWidth::Content>
            <PageHeader
                heading_id=surface.heading_id()
                title=move || surface.title(i18n)
            />
            <PageEmpty>{move || t!(i18n, admin.desktop_surface_unavailable)}</PageEmpty>
            <a class="ob-plugin-link" href="/admin">
                {move || t!(i18n, admin.back_to_overview)}
            </a>
        </PageShell>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_only_admin_surfaces_are_visible_only_outside_desktop_host() {
        assert!(server_only_admin_surfaces_visible(false));
        assert!(!server_only_admin_surfaces_visible(true));
    }

    #[test]
    fn desktop_unavailable_surfaces_have_unique_bounded_dom_heading_ids() {
        let ids = [
            ServerOnlyAdminSurface::People.heading_id(),
            ServerOnlyAdminSurface::Boundaries.heading_id(),
            ServerOnlyAdminSurface::IdentityProviders.heading_id(),
            ServerOnlyAdminSurface::Audit.heading_id(),
        ];
        for (index, id) in ids.iter().enumerate() {
            assert!(!id.is_empty() && id.len() <= 128);
            assert!(
                id.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            );
            assert!(!ids[index + 1..].contains(id));
        }
    }
}
