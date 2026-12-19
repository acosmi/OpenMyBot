//! Authenticated account state shared by Zone 1 (`IconRail`) and the mobile Sheet footer.

use leptos::prelude::*;
use openmybot_contracts::people::CurrentUser;
use openmybot_contracts::runtime_capabilities::RuntimeCapabilityId;

#[cfg(target_arch = "wasm32")]
use crate::api::desktop_transport::is_tauri_host;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    load_current_user, load_session_status, require_admin_status, sign_out_current_session,
};
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::local_confirmation::{LocalConfirmationControl, account_menu_shows_local_confirmation};
use crate::preferences::PreferenceSaveStatus;
use crate::primitives::{
    Avatar, AvatarSize, Button, ButtonSize, ButtonVariant, IconSize, IconView, LocaleSwitch,
    Notice, NoticePresentation, NoticeTone, ThemeToggle,
};
use crate::runtime_capabilities::RuntimeCapabilitiesDirectory;

/// Mount-scoped account and admin visibility projection owned by `AppLayout`.
#[derive(Clone, Copy)]
pub(crate) struct ShellAccount {
    pub(crate) current_user: RwSignal<Option<CurrentUser>>,
    pub(crate) revocable: RwSignal<bool>,
    pub(crate) account_error: RwSignal<bool>,
    pub(crate) admin_visible: RwSignal<bool>,
    pub(crate) sign_out_pending: RwSignal<bool>,
    pub(crate) sign_out_error: RwSignal<bool>,
}

impl ShellAccount {
    /// Load user, session revocability, and admin visibility once for the authenticated mount.
    pub(crate) fn provide() {
        let account = Self {
            current_user: RwSignal::new(None),
            revocable: RwSignal::new(false),
            account_error: RwSignal::new(false),
            admin_visible: RwSignal::new(false),
            sign_out_pending: RwSignal::new(false),
            sign_out_error: RwSignal::new(false),
        };
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let (user, session, admin) = futures_util::join!(
                load_current_user(),
                load_session_status(),
                require_admin_status()
            );
            match user {
                Ok(user) => account.current_user.set(Some(user)),
                Err(_) => account.account_error.set(true),
            }
            match session {
                Ok(session) => account.revocable.set(session.revocable),
                Err(_) => account.account_error.set(true),
            }
            account.admin_visible.set(admin.is_ok());
        });
        provide_context(account);
    }

    pub(crate) fn sign_out(self) {
        if self.sign_out_pending.get_untracked() {
            return;
        }
        self.sign_out_pending.set(true);
        self.sign_out_error.set(false);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            match sign_out_current_session().await {
                Ok(()) => {
                    if let Some(window) = web_sys::window() {
                        _ = window.location().set_href("/sign");
                    }
                }
                Err(_) => {
                    self.sign_out_pending.set(false);
                    self.sign_out_error.set(true);
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.sign_out_pending.set(false);
            self.sign_out_error.set(true);
        }
    }
}

pub(crate) fn use_shell_account() -> ShellAccount {
    expect_context::<ShellAccount>()
}

/// Account avatar disclosure with ThemeToggle, LocaleSwitch, and revocable Sign Out.
#[component]
pub(crate) fn AccountMenu(#[prop(optional)] compact_rail: bool) -> impl IntoView {
    let i18n = use_i18n();
    let account = use_shell_account();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let local_confirmation = use_context::<LocalConfirmationControl>();
    let show_local_confirmation = Signal::derive(move || {
        #[cfg(target_arch = "wasm32")]
        let desktop = is_tauri_host();
        #[cfg(not(target_arch = "wasm32"))]
        let desktop = false;
        account_menu_shows_local_confirmation(
            desktop,
            caps.and_then(|dir| dir.entry(RuntimeCapabilityId::LocalConfirmation)),
        )
    });
    let locale_id = if compact_rail {
        "rail-locale-switch"
    } else {
        "sidebar-locale-switch"
    };
    let pref_prefix = if compact_rail {
        "rail-preferences-editor"
    } else {
        "sidebar-preferences-editor"
    };

    view! {
        <details
            class="ob-account-disclosure"
            on:keydown=crate::primitives::dismiss_disclosure
            on:click=crate::primitives::dismiss_disclosure_link
        >
            <summary
                aria-label=move || t_string!(i18n, shell.account_menu).to_owned()
                title=move || t_string!(i18n, shell.account_menu).to_owned()
            >
                <Show
                    when=move || account.current_user.get().is_some()
                    fallback=move || view! {
                        <IconView icon=Icon::User size=IconSize::Inline />
                        {(!compact_rail).then(|| view! {
                            <span class="ob-account-name">{move || t!(i18n, shell.account)}</span>
                        })}
                    }
                >
                    {move || account.current_user.get().map(|user| {
                        let display = user.name.clone().unwrap_or_else(|| user.email.clone());
                        let size = if compact_rail {
                            AvatarSize::Small
                        } else {
                            AvatarSize::Medium
                        };
                        view! {
                            <Avatar principal_id=user.id.as_str().to_owned() name=display.clone() size />
                            {(!compact_rail).then(|| view! {
                                <span class="ob-account-name">{display}</span>
                            })}
                        }
                    })}
                </Show>
                {(!compact_rail).then(|| view! {
                    <span class="ob-account-chevron">
                        <IconView icon=Icon::ChevronsUpDown size=IconSize::Inline />
                    </span>
                })}
            </summary>
            <div class="ob-account-panel">
                <div class="ob-sidebar-preferences">
                    <ThemeToggle />
                    <LocaleSwitch id=locale_id />
                    <PreferenceSaveStatus id_prefix=pref_prefix />
                </div>
                <Show when=move || show_local_confirmation.get()>
                    <Button
                        variant=ButtonVariant::Chip
                        size=ButtonSize::Medium
                        on_activate=move |_| {
                            if let Some(control) = local_confirmation {
                                control.prompt();
                            }
                        }
                    >
                        <IconView icon=Icon::ShieldCheck size=IconSize::Inline />
                        <span>{move || t!(i18n, local_confirmation.account_action)}</span>
                    </Button>
                </Show>
                <Show when=move || account.revocable.get()>
                    <Button
                        variant=ButtonVariant::DangerText
                        size=ButtonSize::Medium
                        loading=account.sign_out_pending
                        on_activate=move |_| account.sign_out()
                    >
                        <IconView icon=Icon::LogOut size=IconSize::Inline />
                        <span>{move || t!(i18n, auth.sign_out)}</span>
                    </Button>
                </Show>
                <Show when=move || account.sign_out_error.get()>
                    <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                        {move || t!(i18n, auth.sign_out_error)}
                    </Notice>
                </Show>
                <Show when=move || account.account_error.get()>
                    <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                        {move || t!(i18n, account.load_failed)}
                    </Notice>
                </Show>
            </div>
        </details>
    }
    .into_any()
}

/// The section root itself or any page beneath it, never a sibling that only shares the prefix.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn is_section_path(pathname: &str, root: &str) -> bool {
    pathname == root
        || pathname
            .strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::is_section_path;

    #[test]
    fn a_section_is_current_on_its_root_and_pages_beneath_it_only() {
        assert!(is_section_path("/admin", "/admin"));
        assert!(is_section_path("/admin/audit", "/admin"));
        assert!(!is_section_path("/admin-old", "/admin"));
        assert!(!is_section_path("/settings", "/admin"));
        assert!(is_section_path("/settings/memory", "/settings"));
    }
}
