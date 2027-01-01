//! Secondary Settings & Admin Modal Dialog (`D8`).
//!
//! Renders `/settings/*` and `/admin/*` inside a centered floating two-pane modal dialog
//! (`min(980px, 90vw) × min(740px, 86vh)`, `16px` radius) overlaid over the preserved live
//! Bot sidebar and dimmed workbench. Preserves all real routes, OAuth callbacks, deep links,
//! `WorkspaceLoginGate` `/settings/models` exemption, `configuration_writes`, and nested
//! `--z-sub-dialog` modal stacking.

use leptos::prelude::*;
use leptos_router::hooks::{use_location, use_navigate};

use crate::api::desktop_transport::is_tauri_host;
use crate::features::admin::server_only_admin_surfaces_visible;
use crate::features::layout::tab_current;
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
#[cfg(target_arch = "wasm32")]
use crate::primitives::modal::is_top_open_modal;
use crate::primitives::modal::{push_open_modal, remove_open_modal};
use crate::primitives::{Avatar, AvatarSize, IconSize, IconView};
use crate::shell::app_sidebar::use_shell_account;

pub(crate) const SETTINGS_MODAL_ID: &str = "settings-modal-shell";

/// True when `pathname` belongs to the Settings or Admin modal surface.
#[must_use]
pub(crate) fn is_settings_or_admin_route(pathname: &str) -> bool {
    tab_current(pathname, "/settings", true) || tab_current(pathname, "/admin", true)
}

/// Mount-scoped controller shared across the app shell for opening, closing, and remembering
/// the active workspace route behind the D8 Settings modal.
#[derive(Clone, Copy)]
pub(crate) struct SettingsModalControl {
    pub(crate) last_workspace_href: RwSignal<String>,
    pub(crate) search: RwSignal<String>,
}

impl SettingsModalControl {
    pub(crate) fn provide() -> Self {
        let control = Self {
            last_workspace_href: RwSignal::new("/".to_owned()),
            search: RwSignal::new(String::new()),
        };
        provide_context(control);
        let location = use_location();
        Effect::new(move |_| {
            let pathname = location.pathname.get();
            let search_qs = location.search.get();
            if !is_settings_or_admin_route(&pathname) && !pathname.is_empty() {
                let full = if search_qs.is_empty() {
                    pathname
                } else if search_qs.starts_with('?') {
                    format!("{pathname}{search_qs}")
                } else {
                    format!("{pathname}?{search_qs}")
                };
                control.last_workspace_href.set(full);
            }
        });
        #[cfg(target_arch = "wasm32")]
        install_cmd_comma_shortcut(control);
        control
    }

    pub(crate) fn close(self) {
        self.search.set(String::new());
        let target = self.last_workspace_href.get_untracked();
        let target = if target.is_empty() || is_settings_or_admin_route(&target) {
            "/".to_owned()
        } else {
            target
        };
        let navigate = use_navigate();
        navigate(&target, Default::default());
    }
}

pub(crate) fn use_settings_modal() -> Option<SettingsModalControl> {
    use_context::<SettingsModalControl>()
}

#[cfg(target_arch = "wasm32")]
fn install_cmd_comma_shortcut(control: SettingsModalControl) {
    use wasm_bindgen::{JsCast, closure::Closure};

    let Some(window) = web_sys::window() else {
        return;
    };
    let navigate = use_navigate();
    let location = use_location();
    let callback = Closure::<dyn FnMut(leptos::ev::KeyboardEvent)>::new(
        move |event: leptos::ev::KeyboardEvent| {
            if event.default_prevented() || event.is_composing() {
                return;
            }
            if (event.meta_key() || event.ctrl_key())
                && !event.shift_key()
                && !event.alt_key()
                && event.key() == ","
            {
                event.prevent_default();
                let current = location.pathname.get_untracked();
                if is_settings_or_admin_route(&current) {
                    control.close();
                } else {
                    navigate("/settings", Default::default());
                }
            }
        },
    );
    let listener: js_sys::Function = callback
        .as_ref()
        .unchecked_ref::<js_sys::Function>()
        .clone();
    _ = window.add_event_listener_with_callback("keydown", &listener);
    let stored = StoredValue::new_local((window, listener, callback));
    on_cleanup(move || {
        let _ = stored.try_with_value(|(cleanup_window, listener, _)| {
            _ = cleanup_window.remove_event_listener_with_callback("keydown", listener);
        });
    });
}

#[derive(Clone, Copy)]
struct NavEntry {
    href: &'static str,
    nested: bool,
    icon: Icon,
    label: fn(Locale) -> &'static str,
    keywords: &'static str,
    server_only: bool,
}

impl PartialEq for NavEntry {
    fn eq(&self, other: &Self) -> bool {
        self.href == other.href
    }
}
impl Eq for NavEntry {}

const PREF_ENTRIES: &[NavEntry] = &[
    NavEntry {
        href: "/settings",
        nested: false,
        icon: Icon::Settings,
        label: |l| td_string!(l, settings.nav_general),
        keywords: "general theme language appearance shortcut 常规 外观 主题 语言 快捷键",
        server_only: false,
    },
    NavEntry {
        href: "/settings/models",
        nested: false,
        icon: Icon::Box,
        label: |l| td_string!(l, models.title),
        keywords: "models acosmi custom openai anthropic api key 模型 服务 账号 自定义",
        server_only: false,
    },
    NavEntry {
        href: "/settings/connected-accounts",
        nested: true,
        icon: Icon::Plug,
        label: |l| td_string!(l, settings.nav_connected_accounts),
        keywords: "connected accounts tools mcp oauth drive 工具 连接 授权",
        server_only: false,
    },
    NavEntry {
        href: "/settings/memory",
        nested: false,
        icon: Icon::Brain,
        label: |l| td_string!(l, shell.nav_memory),
        keywords: "memory remember 记忆",
        server_only: false,
    },
    NavEntry {
        href: "/settings/components-gallery",
        nested: true,
        icon: Icon::LayoutGrid,
        label: |l| td_string!(l, settings.nav_gallery),
        keywords: "interactive components gallery 交互组件 组件库",
        server_only: false,
    },
];

const ADMIN_ENTRIES: &[NavEntry] = &[
    NavEntry {
        href: "/admin",
        nested: false,
        icon: Icon::LayoutDashboard,
        label: |l| td_string!(l, admin.nav_overview),
        keywords: "admin overview 管理 总览",
        server_only: false,
    },
    NavEntry {
        href: "/admin/people",
        nested: false,
        icon: Icon::Users,
        label: |l| td_string!(l, admin.nav_people),
        keywords: "people members roles users 成员 权限",
        server_only: true,
    },
    NavEntry {
        href: "/admin/boundaries",
        nested: false,
        icon: Icon::Shield,
        label: |l| td_string!(l, boundaries.title),
        keywords: "boundaries policy approval security 边界 策略 安全 审批",
        server_only: false,
    },
    NavEntry {
        href: "/admin/credentials",
        nested: false,
        icon: Icon::Key,
        label: |l| td_string!(l, credentials.title),
        keywords: "credentials secrets keys vault 凭据 密钥",
        server_only: false,
    },
    NavEntry {
        href: "/admin/plugins",
        nested: true,
        icon: Icon::Plug,
        label: |l| td_string!(l, plugins.title),
        keywords: "plugins mcp servers 插件",
        server_only: false,
    },
    NavEntry {
        href: "/admin/skills",
        nested: false,
        icon: Icon::FileText,
        label: |l| td_string!(l, skills.deployment_title),
        keywords: "skills deployment 技能 部署",
        server_only: false,
    },
    NavEntry {
        href: "/admin/computers",
        nested: false,
        icon: Icon::Monitor,
        label: |l| td_string!(l, computer.admin_title),
        keywords: "computers desktop sandbox 电脑 环境",
        server_only: false,
    },
    NavEntry {
        href: "/admin/components",
        nested: true,
        icon: Icon::LayoutGrid,
        label: |l| td_string!(l, admin.nav_components),
        keywords: "components governance 组件 管理",
        server_only: false,
    },
    NavEntry {
        href: "/admin/identity-providers",
        nested: false,
        icon: Icon::Landmark,
        label: |l| td_string!(l, admin.nav_identity_providers),
        keywords: "identity providers sso oidc saml 身份 提供方",
        server_only: true,
    },
    NavEntry {
        href: "/admin/audit",
        nested: false,
        icon: Icon::ScrollText,
        label: |l| td_string!(l, admin.nav_audit),
        keywords: "audit logs history 审计 日志",
        server_only: true,
    },
    NavEntry {
        href: "/admin/playground",
        nested: false,
        icon: Icon::Code,
        label: |l| td_string!(l, admin.playground_title),
        keywords: "playground sandbox 演练场 沙箱",
        server_only: false,
    },
];

fn matches_query(entry: &NavEntry, locale: Locale, query: &str) -> bool {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return true;
    }
    (entry.label)(locale).to_lowercase().contains(&needle)
        || entry.keywords.to_lowercase().contains(&needle)
}

/// Floating two-pane Settings & Admin modal dialog rendered over the dimmed live Bot shell.
#[component]
pub(crate) fn SettingsModalShell(children: Children) -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let account = use_shell_account();
    let modal = use_settings_modal();
    let search = modal
        .map(|c| c.search)
        .unwrap_or_else(|| RwSignal::new(String::new()));
    let show_server_only = server_only_admin_surfaces_visible(is_tauri_host());

    // Register with the shared ModalStack so nested `<Dialog>`s stack above this modal
    // (`--z-sub-dialog: 105`) and Esc closes one layer at a time.
    let _ = push_open_modal(SETTINGS_MODAL_ID);
    on_cleanup(|| {
        remove_open_modal(SETTINGS_MODAL_ID);
    });

    let close_modal = move || {
        if let Some(ctrl) = modal {
            ctrl.close();
        }
    };

    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::{JsCast, closure::Closure};
        if let Some(document) = web_sys::window().and_then(|w| w.document()) {
            let callback = Closure::<dyn FnMut(leptos::ev::KeyboardEvent)>::new(
                move |event: leptos::ev::KeyboardEvent| {
                    if event.default_prevented() || event.is_composing() {
                        return;
                    }
                    if event.key() == "Escape" && is_top_open_modal(SETTINGS_MODAL_ID) {
                        event.prevent_default();
                        close_modal();
                    }
                },
            );
            let listener: js_sys::Function = callback
                .as_ref()
                .unchecked_ref::<js_sys::Function>()
                .clone();
            _ = document.add_event_listener_with_callback("keydown", &listener);
            let stored = StoredValue::new_local((document, listener, callback));
            on_cleanup(move || {
                let _ = stored.try_with_value(|(cleanup_doc, listener, _)| {
                    _ = cleanup_doc.remove_event_listener_with_callback("keydown", listener);
                });
            });
        }
    }

    let pathname = location.pathname;
    let filtered_prefs = Memo::new(move |_| {
        let q = search.get();
        let locale = i18n.get_locale();
        PREF_ENTRIES
            .iter()
            .copied()
            .filter(|entry| {
                (!entry.server_only || show_server_only) && matches_query(entry, locale, &q)
            })
            .collect::<Vec<_>>()
    });
    let filtered_admin = Memo::new(move |_| {
        if !account.admin_visible.get() {
            return Vec::new();
        }
        let q = search.get();
        let locale = i18n.get_locale();
        ADMIN_ENTRIES
            .iter()
            .copied()
            .filter(|entry| {
                (!entry.server_only || show_server_only) && matches_query(entry, locale, &q)
            })
            .collect::<Vec<_>>()
    });

    view! {
        <div
            class="ob-settings-modal-layer"
            on:click=move |event| {
                #[cfg(target_arch = "wasm32")]
                {
                    use wasm_bindgen::JsCast as _;
                    let on_backdrop = event
                        .target()
                        .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
                        .is_some_and(|el| el.class_list().contains("ob-settings-modal-layer"));
                    if on_backdrop && is_top_open_modal(SETTINGS_MODAL_ID) {
                        close_modal();
                    }
                }
                #[cfg(not(target_arch = "wasm32"))]
                let _ = event;
            }
        >
            <div
                id="settings-modal-shell-panel"
                class="ob-settings-modal"
                role="dialog"
                aria-modal="true"
                aria-label=move || t_string!(i18n, settings.title).to_owned()
            >
                <aside class="ob-settings-modal-nav" aria-label=move || t_string!(i18n, settings.title).to_owned()>
                    <div class="ob-settings-search-wrap">
                        <IconView icon=Icon::Search size=IconSize::Inline />
                        <input
                            type="search"
                            class="ob-settings-search"
                            aria-label=move || t_string!(i18n, settings.search_placeholder).to_owned()
                            placeholder=move || t_string!(i18n, settings.search_placeholder)
                            prop:value=move || search.get()
                            on:input=move |event| search.set(event_target_value(&event))
                        />
                    </div>
                    <div class="ob-settings-nav-scroll">
                        <Show when=move || !filtered_prefs.with(Vec::is_empty)>
                            <div class="ob-settings-nav-group">
                                <div class="ob-settings-nav-group-label">
                                    {move || t!(i18n, settings.group_preferences)}
                                </div>
                                <For
                                    each=move || filtered_prefs.get()
                                    key=|entry| entry.href
                                    children=move |entry| {
                                        view! {
                                            <a
                                                class="ob-settings-nav-item"
                                                href=entry.href
                                                aria-current=move || {
                                                    tab_current(&pathname.get(), entry.href, entry.nested)
                                                        .then_some("page")
                                                }
                                            >
                                                <IconView icon=entry.icon size=IconSize::Inline />
                                                <span class="truncate">{move || (entry.label)(i18n.get_locale())}</span>
                                            </a>
                                        }
                                    }
                                />
                            </div>
                        </Show>
                        <Show when=move || !filtered_admin.with(Vec::is_empty)>
                            <div class="ob-settings-nav-group">
                                <div class="ob-settings-nav-group-label">
                                    {move || t!(i18n, settings.group_admin_security)}
                                </div>
                                <For
                                    each=move || filtered_admin.get()
                                    key=|entry| entry.href
                                    children=move |entry| {
                                        view! {
                                            <a
                                                class="ob-settings-nav-item"
                                                href=entry.href
                                                aria-current=move || {
                                                    tab_current(&pathname.get(), entry.href, entry.nested)
                                                        .then_some("page")
                                                }
                                            >
                                                <IconView icon=entry.icon size=IconSize::Inline />
                                                <span class="truncate">{move || (entry.label)(i18n.get_locale())}</span>
                                            </a>
                                        }
                                    }
                                />
                            </div>
                        </Show>
                        <Show when=move || {
                            filtered_prefs.with(Vec::is_empty) && filtered_admin.with(Vec::is_empty)
                        }>
                            <p class="ob-sidebar-search-empty">{move || t!(i18n, settings.search_empty)}</p>
                        </Show>
                    </div>
                    <div class="ob-settings-nav-account">
                        {move || {
                            if let Some(user) = account.current_user.get() {
                                let primary = user.name.clone().unwrap_or_else(|| user.email.clone());
                                let secondary = user.name.as_ref().map(|_| user.email.clone());
                                view! {
                                    <span class="ob-avatar-dot-wrap">
                                        <Avatar
                                            principal_id=user.id.as_str().to_owned()
                                            name=primary.clone()
                                            size=AvatarSize::Small
                                        />
                                        <span class="ob-online-dot" aria-hidden="true" />
                                    </span>
                                    <div class="ob-account-copy">
                                        <span class="ob-account-primary">{primary}</span>
                                        {secondary.map(|email| view! {
                                            <span class="ob-account-secondary">{email}</span>
                                        })}
                                    </div>
                                }
                                .into_any()
                            } else {
                                view! {
                                    <IconView icon=Icon::User size=IconSize::Inline />
                                    <span class="ob-account-primary">{move || t!(i18n, shell.account)}</span>
                                }
                                .into_any()
                            }
                        }}
                    </div>
                </aside>
                <div class="ob-settings-modal-body">
                    <button
                        type="button"
                        class="ob-settings-modal-close"
                        aria-label=move || t_string!(i18n, settings.modal_close).to_owned()
                        title=move || t_string!(i18n, settings.modal_close).to_owned()
                        on:click=move |_| close_modal()
                    >
                        <IconView icon=Icon::X size=IconSize::Inline />
                    </button>
                    <div class="ob-settings-modal-scroll">
                        {children()}
                    </div>
                </div>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_and_admin_paths_activate_modal_surface() {
        assert!(is_settings_or_admin_route("/settings"));
        assert!(is_settings_or_admin_route("/settings/models"));
        assert!(is_settings_or_admin_route("/admin"));
        assert!(is_settings_or_admin_route("/admin/plugins/a"));
        assert!(!is_settings_or_admin_route("/"));
        assert!(!is_settings_or_admin_route("/bot"));
        assert!(!is_settings_or_admin_route("/approvals"));
        assert!(!is_settings_or_admin_route("/agents"));
    }

    #[test]
    fn nav_search_matches_both_chinese_and_english_keywords() {
        assert!(matches_query(&PREF_ENTRIES[1], Locale::zh_CN, "模型"));
        assert!(matches_query(&PREF_ENTRIES[1], Locale::en, "openai"));
        assert!(!matches_query(
            &PREF_ENTRIES[1],
            Locale::en,
            "nonexistent-xyz"
        ));
    }
}
