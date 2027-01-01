//! Pathless root and four-zone flush authenticated application layouts (`UI spec v5.3`).

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::use_location;

use crate::api::desktop_transport::is_tauri_host;
use crate::features::bot_threads::{BotWork, use_bot_work};
use crate::features::computer::workspace::{
    WorkbenchPane, WorkspaceControls, install_workbench_geometry, install_workbench_route_policy,
    is_workbench_route,
};
use crate::features::layout::tab_current;
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
use crate::preferences::provide_ui_preferences;
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, Dialog, DialogBody, DialogContent, DialogFooter, IconSize,
    IconView, Sidebar, SidebarProvider, SidebarTrigger, ToastClearControl, use_sidebar,
};
use crate::shell::AppSidebar;
use crate::shell::app_sidebar::{AccountMenu, ShellAccount, use_shell_account};
use crate::shell::onboarding::{
    OnboardingControl, OnboardingModal, WorkspaceLoginGate, WorkspaceLoginGateControl,
    WorkspaceSyncBanner, use_onboarding,
};

/// Pure UI `localStorage` key storing the ordered closed-enum IDs of pinned Zone 1 tool shortcuts.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) const RAIL_SHORTCUTS_STORAGE_KEY: &str = "wrokbot.rail.shortcuts.v1";

/// Hard upper bound on user-pinned shortcuts below the fixed Workbench `/` anchor (`UI spec v5.3`).
pub(crate) const MAX_RAIL_SHORTCUTS: usize = 6;

/// Default pinned tool shortcuts (2 items below the fixed `/` Workbench anchor).
pub(crate) const DEFAULT_RAIL_SHORTCUTS: [RailShortcutId; 2] =
    [RailShortcutId::Approvals, RailShortcutId::Skills];

/// Closed 8-item whitelist of optional Zone 1 Tool Rail shortcuts (`UI spec v5.3`).
///
/// The primary `/` Workbench anchor is fixed at the top and is never part of this enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RailShortcutId {
    Approvals,
    Skills,
    Agents,
    ConnectedAccounts,
    Memory,
    Models,
    Computers,
    Playground,
}

impl RailShortcutId {
    /// Complete closed 8-item inventory in canonical order.
    pub(crate) const ALL: [Self; 8] = [
        Self::Approvals,
        Self::Skills,
        Self::Agents,
        Self::ConnectedAccounts,
        Self::Memory,
        Self::Models,
        Self::Computers,
        Self::Playground,
    ];

    /// Stable closed wire/storage token.
    #[must_use]
    pub(crate) const fn id(self) -> &'static str {
        match self {
            Self::Approvals => "approvals",
            Self::Skills => "skills",
            Self::Agents => "agents",
            Self::ConnectedAccounts => "connected_accounts",
            Self::Memory => "memory",
            Self::Models => "models",
            Self::Computers => "computers",
            Self::Playground => "playground",
        }
    }

    /// Parse one closed storage token.
    #[cfg(any(target_arch = "wasm32", test))]
    #[must_use]
    pub(crate) fn from_id(raw: &str) -> Option<Self> {
        match raw {
            "approvals" => Some(Self::Approvals),
            "skills" => Some(Self::Skills),
            "agents" => Some(Self::Agents),
            "connected_accounts" => Some(Self::ConnectedAccounts),
            "memory" => Some(Self::Memory),
            "models" => Some(Self::Models),
            "computers" => Some(Self::Computers),
            "playground" => Some(Self::Playground),
            _ => None,
        }
    }

    /// Target route path.
    #[must_use]
    pub(crate) const fn href(self) -> &'static str {
        match self {
            Self::Approvals => "/approvals",
            Self::Skills => "/skills",
            Self::Agents => "/agents",
            Self::ConnectedAccounts => "/settings/connected-accounts",
            Self::Memory => "/settings/memory",
            Self::Models => "/settings/models",
            Self::Computers => "/admin/computers",
            Self::Playground => "/admin/playground",
        }
    }

    /// Icon for Zone 1 rail, mobile sheet, and customizer rows.
    #[must_use]
    pub(crate) const fn icon(self) -> Icon {
        match self {
            Self::Approvals => Icon::Inbox,
            Self::Skills => Icon::WandSparkles,
            Self::Agents => Icon::Sparkles,
            Self::ConnectedAccounts => Icon::Plug,
            Self::Memory => Icon::Brain,
            Self::Models => Icon::Box,
            Self::Computers => Icon::Monitor,
            Self::Playground => Icon::Code,
        }
    }

    /// Localized label for tooltips, aria-labels, and editor rows.
    #[must_use]
    pub(crate) fn label(self, locale: Locale) -> &'static str {
        match self {
            Self::Approvals => td_string!(locale, admin.nav_approvals),
            Self::Skills => td_string!(locale, shell.nav_skills),
            Self::Agents => td_string!(locale, shell.nav_agents),
            Self::ConnectedAccounts => td_string!(locale, settings.nav_connected_accounts),
            Self::Memory => td_string!(locale, shell.nav_memory),
            Self::Models => td_string!(locale, models.title),
            Self::Computers => td_string!(locale, computer.admin_title),
            Self::Playground => td_string!(locale, admin.playground_title),
        }
    }

    /// Whether this shortcut is authorized on the current actor role and host surface.
    #[must_use]
    pub(crate) const fn is_authorized(self, admin_visible: bool, is_desktop: bool) -> bool {
        match self {
            Self::Approvals
            | Self::Skills
            | Self::Agents
            | Self::ConnectedAccounts
            | Self::Memory
            | Self::Models => true,
            Self::Computers => admin_visible && is_desktop,
            Self::Playground => admin_visible,
        }
    }

    /// Whether `pathname` activates this shortcut.
    #[must_use]
    pub(crate) fn is_current(self, pathname: &str) -> bool {
        tab_current(pathname, self.href(), true)
    }
}

/// Parse persisted `wrokbot.rail.shortcuts.v1` JSON strictly:
/// - Valid empty `[]` is preserved verbatim (never reset to default).
/// - Valid string arrays are deduplicated against the closed whitelist and capped to 6 items;
///   a non-empty array with zero recognized tokens is treated as corrupted and falls back.
/// - Malformed JSON, non-arrays, or non-string items fall back to [`DEFAULT_RAIL_SHORTCUTS`].
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn parse_rail_shortcuts(raw: &str) -> Vec<RailShortcutId> {
    let Ok(ids) = serde_json::from_str::<Vec<String>>(raw) else {
        return DEFAULT_RAIL_SHORTCUTS.to_vec();
    };
    if ids.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(ids.len().min(MAX_RAIL_SHORTCUTS));
    for token in &ids {
        if let Some(id) = RailShortcutId::from_id(token)
            && !out.contains(&id)
        {
            out.push(id);
            if out.len() >= MAX_RAIL_SHORTCUTS {
                break;
            }
        }
    }
    if out.is_empty() {
        DEFAULT_RAIL_SHORTCUTS.to_vec()
    } else {
        out
    }
}

/// Serialize pinned shortcuts as a closed JSON string array.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn serialize_rail_shortcuts(items: &[RailShortcutId]) -> String {
    let tokens: Vec<&'static str> = items
        .iter()
        .take(MAX_RAIL_SHORTCUTS)
        .map(|id| id.id())
        .collect();
    serde_json::to_string(&tokens).unwrap_or_else(|_| "[\"approvals\",\"skills\"]".to_owned())
}

/// Filter stored shortcuts by current actor role and host, deduplicating and capping at 6.
#[must_use]
pub(crate) fn visible_rail_shortcuts(
    stored: &[RailShortcutId],
    admin_visible: bool,
    is_desktop: bool,
) -> Vec<RailShortcutId> {
    let mut out = Vec::with_capacity(stored.len().min(MAX_RAIL_SHORTCUTS));
    for &id in stored {
        if id.is_authorized(admin_visible, is_desktop) && !out.contains(&id) {
            out.push(id);
            if out.len() >= MAX_RAIL_SHORTCUTS {
                break;
            }
        }
    }
    out
}

/// All authorized shortcut candidates ordered with currently pinned items first (preserving their
/// user order) followed by unpinned authorized items in canonical order.
#[must_use]
pub(crate) fn ordered_authorized_shortcuts(
    stored: &[RailShortcutId],
    admin_visible: bool,
    is_desktop: bool,
) -> Vec<RailShortcutId> {
    let mut ordered = visible_rail_shortcuts(stored, admin_visible, is_desktop);
    for id in RailShortcutId::ALL {
        if id.is_authorized(admin_visible, is_desktop) && !ordered.contains(&id) {
            ordered.push(id);
        }
    }
    ordered
}

/// Single `aria-current="page"` guard for the merged Settings / Admin gear (`UI spec v5.3`):
/// true on `/settings*` or `/admin*` ONLY when no visible pinned shortcut already owns `pathname`.
#[must_use]
pub(crate) fn rail_gear_is_current(pathname: &str, visible: &[RailShortcutId]) -> bool {
    let in_settings_or_admin =
        tab_current(pathname, "/settings", true) || tab_current(pathname, "/admin", true);
    in_settings_or_admin && !visible.iter().any(|shortcut| shortcut.is_current(pathname))
}

#[cfg(target_arch = "wasm32")]
fn load_rail_shortcuts_storage() -> Vec<RailShortcutId> {
    let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) else {
        return DEFAULT_RAIL_SHORTCUTS.to_vec();
    };
    match storage.get_item(RAIL_SHORTCUTS_STORAGE_KEY) {
        Ok(Some(raw)) => parse_rail_shortcuts(&raw),
        _ => DEFAULT_RAIL_SHORTCUTS.to_vec(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn load_rail_shortcuts_storage() -> Vec<RailShortcutId> {
    DEFAULT_RAIL_SHORTCUTS.to_vec()
}

#[cfg(target_arch = "wasm32")]
fn save_rail_shortcuts_storage(items: &[RailShortcutId]) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(RAIL_SHORTCUTS_STORAGE_KEY, &serialize_rail_shortcuts(items));
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn save_rail_shortcuts_storage(_items: &[RailShortcutId]) {}

/// Mount-scoped reactive state for the customizable Zone 1 Tool Rail and its editor dialog.
#[derive(Clone, Copy)]
pub(crate) struct RailShortcutsControl {
    pub(crate) shortcuts: RwSignal<Vec<RailShortcutId>>,
    pub(crate) customize_open: RwSignal<bool>,
}

impl RailShortcutsControl {
    pub(crate) fn provide() -> Self {
        let control = Self {
            shortcuts: RwSignal::new(load_rail_shortcuts_storage()),
            customize_open: RwSignal::new(false),
        };
        provide_context(control);
        control
    }

    pub(crate) fn toggle(self, id: RailShortcutId, admin_visible: bool, is_desktop: bool) {
        let mut next =
            visible_rail_shortcuts(&self.shortcuts.get_untracked(), admin_visible, is_desktop);
        if let Some(pos) = next.iter().position(|existing| *existing == id) {
            next.remove(pos);
        } else if id.is_authorized(admin_visible, is_desktop) && next.len() < MAX_RAIL_SHORTCUTS {
            next.push(id);
        }
        save_rail_shortcuts_storage(&next);
        self.shortcuts.set(next);
    }

    pub(crate) fn move_up(self, id: RailShortcutId, admin_visible: bool, is_desktop: bool) {
        let mut next =
            visible_rail_shortcuts(&self.shortcuts.get_untracked(), admin_visible, is_desktop);
        let Some(vis_idx) = next.iter().position(|item| *item == id) else {
            return;
        };
        if vis_idx == 0 {
            return;
        }
        next.swap(vis_idx, vis_idx - 1);
        save_rail_shortcuts_storage(&next);
        self.shortcuts.set(next);
    }

    pub(crate) fn move_down(self, id: RailShortcutId, admin_visible: bool, is_desktop: bool) {
        let mut next =
            visible_rail_shortcuts(&self.shortcuts.get_untracked(), admin_visible, is_desktop);
        let Some(vis_idx) = next.iter().position(|item| *item == id) else {
            return;
        };
        if vis_idx + 1 >= next.len() {
            return;
        }
        next.swap(vis_idx, vis_idx + 1);
        save_rail_shortcuts_storage(&next);
        self.shortcuts.set(next);
    }

    pub(crate) fn reset_defaults(self) {
        let defaults = DEFAULT_RAIL_SHORTCUTS.to_vec();
        save_rail_shortcuts_storage(&defaults);
        self.shortcuts.set(defaults);
    }
}

pub(crate) fn use_rail_shortcuts() -> RailShortcutsControl {
    expect_context::<RailShortcutsControl>()
}

/// Reusable 8-choose-6 shortcut checklist, reorderer, and direct-reachability launcher mounted
/// in both the rail-tail customize dialog and `/settings` General Settings.
#[component]
pub(crate) fn RailShortcutsEditor(#[prop(optional)] close_on_navigate: bool) -> impl IntoView {
    let i18n = use_i18n();
    let account = use_shell_account();
    let control = use_rail_shortcuts();
    let is_desktop = is_tauri_host();

    let visible_selected = Signal::derive(move || {
        visible_rail_shortcuts(
            &control.shortcuts.get(),
            account.admin_visible.get(),
            is_desktop,
        )
    });
    let ordered_items = Signal::derive(move || {
        ordered_authorized_shortcuts(
            &control.shortcuts.get(),
            account.admin_visible.get(),
            is_desktop,
        )
    });

    view! {
        <div class="ob-rail-shortcut-list">
            <p class="text-xs text-fg-muted m-0" role="status">
                {move || t!(
                    i18n,
                    shell.rail_customize_count,
                    count = move || visible_selected.get().len()
                )}
            </p>
            <For
                each=move || ordered_items.get()
                key=|id| id.id()
                children=move |id| {
                    let selected_pos = Signal::derive(move || {
                        visible_selected.get().iter().position(|item| *item == id)
                    });
                    let check_disabled = Signal::derive(move || {
                        selected_pos.get().is_none()
                            && visible_selected.get().len() >= MAX_RAIL_SHORTCUTS
                    });
                    let can_move_up =
                        Signal::derive(move || selected_pos.get().is_some_and(|pos| pos > 0));
                    let can_move_down = Signal::derive(move || {
                        selected_pos
                            .get()
                            .is_some_and(|pos| pos + 1 < visible_selected.get().len())
                    });
                    view! {
                        <div class="ob-rail-shortcut-row">
                            <label class="ob-rail-shortcut-check">
                                <input
                                    type="checkbox"
                                    prop:checked=move || selected_pos.get().is_some()
                                    disabled=move || check_disabled.get()
                                    on:change=move |_| {
                                        control.toggle(id, account.admin_visible.get_untracked(), is_desktop);
                                    }
                                />
                                <IconView icon=id.icon() size=IconSize::Inline />
                                <span>{move || id.label(i18n.get_locale())}</span>
                            </label>
                            <div class="ob-rail-shortcut-actions">
                                <Show when=move || selected_pos.get().is_some()>
                                    <Button
                                        variant=ButtonVariant::Ghost
                                        size=ButtonSize::Small
                                        disabled=Signal::derive(move || !can_move_up.get())
                                        aria_label=move || t_string!(i18n, shell.rail_move_up).to_owned()
                                        on_activate=move |_| {
                                            control.move_up(id, account.admin_visible.get_untracked(), is_desktop);
                                        }
                                    >
                                        <IconView icon=Icon::ArrowUp size=IconSize::Inline />
                                    </Button>
                                    <Button
                                        variant=ButtonVariant::Ghost
                                        size=ButtonSize::Small
                                        disabled=Signal::derive(move || !can_move_down.get())
                                        aria_label=move || t_string!(i18n, shell.rail_move_down).to_owned()
                                        on_activate=move |_| {
                                            control.move_down(id, account.admin_visible.get_untracked(), is_desktop);
                                        }
                                    >
                                        <IconView icon=Icon::ArrowDown size=IconSize::Inline />
                                    </Button>
                                </Show>
                                <a
                                    class="ob-onboarding-link"
                                    href=id.href()
                                    on:click=move |_| {
                                        if close_on_navigate {
                                            control.customize_open.set(false);
                                        }
                                    }
                                >
                                    {move || t!(i18n, shell.rail_open_page)}
                                </a>
                            </div>
                        </div>
                    }
                }
            />
        </div>
    }
}

#[component]
fn RailShortcutsDialog() -> impl IntoView {
    let i18n = use_i18n();
    let control = use_rail_shortcuts();
    view! {
        <Dialog id="rail-shortcuts-dialog" open=control.customize_open>
            <DialogContent
                title=move || t_string!(i18n, shell.rail_customize_title).to_owned()
                description=move || t_string!(i18n, shell.rail_customize_description).to_owned()
            >
                <DialogBody>
                    <Show when=move || control.customize_open.get()>
                        <RailShortcutsEditor close_on_navigate=true />
                    </Show>
                </DialogBody>
                <DialogFooter>
                    <Button
                        id="rail-shortcuts-reset"
                        variant=ButtonVariant::Ghost
                        size=ButtonSize::Small
                        on_activate=move |_| control.reset_defaults()
                    >
                        <IconView icon=Icon::Undo2 size=IconSize::Inline />
                        <span>{move || t!(i18n, shell.rail_reset_defaults)}</span>
                    </Button>
                    <Button
                        id="rail-shortcuts-close"
                        variant=ButtonVariant::Primary
                        size=ButtonSize::Small
                        on_activate=move |_| control.customize_open.set(false)
                    >
                        {move || t!(i18n, common.close)}
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    }
}

/// Mount-scoped one-shot composer prefill used by expired approval Re-request actions (`D2`).
/// Never auto-sends: fills the destination assistant's composer draft so the user confirms before sending.
#[derive(Clone, Copy)]
pub(crate) struct ComposerPrefillControl {
    pending: RwSignal<Option<(String, String)>>,
}

impl ComposerPrefillControl {
    pub(crate) fn provide() -> Self {
        let control = Self {
            pending: RwSignal::new(None),
        };
        provide_context(control);
        control
    }

    pub(crate) fn request(self, bot_id: String, text: String) {
        let _ = self.pending.try_set(Some((bot_id, text)));
    }

    pub(crate) fn has_for(self, bot_id: &str) -> bool {
        self.pending
            .with(|entry| entry.as_ref().is_some_and(|(id, _)| id == bot_id))
    }

    pub(crate) fn take_for(self, bot_id: &str) -> Option<String> {
        let current = self.pending.try_get_untracked().flatten()?;
        if current.0 == bot_id {
            let _ = self.pending.try_set(None);
            Some(current.1)
        } else {
            None
        }
    }
}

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
    crate::features::channels::composer::model_preference::ModelPreferenceControl::provide();
    crate::features::channels::composer::model_preference::ThinkingEffortControl::provide();
    let toast_clear = ToastClearControl::provide();
    ComposerPrefillControl::provide();
    crate::features::settings::modal_shell::SettingsModalControl::provide();
    RailShortcutsControl::provide();
    OnboardingControl::provide();
    let login_gate = WorkspaceLoginGateControl::provide();
    let caps = use_context::<crate::runtime_capabilities::RuntimeCapabilitiesDirectory>();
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
    install_gate_background_inert(login_gate, location.clone(), caps, toast_clear);
    let workbench_route = Signal::derive(move || is_workbench_route(&location.pathname.get()));
    let collapsed = RwSignal::new(false);
    crate::shell::layout_widths::LayoutWidthsControl::provide(
        Signal::derive(move || !collapsed.get()),
        Signal::derive(move || workbench_route.get() && controls.wide.get() && controls.open.get()),
        controls.expanded_wide,
    );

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
                            <WorkspaceSyncBanner />
                            {children()}
                        </main>
                    </div>
                    <WorkbenchPane is_workbench_route=workbench_route />
                </div>
            </div>
            <crate::features::agents::NewBotModal />
            <crate::features::channels::thread_history_deletion::ThreadHistoryDeletionDialog />
            <RailShortcutsDialog />
            <WorkspaceLoginGate />
            <OnboardingModal />
            <crate::local_confirmation::LocalConfirmationDialog />
            <crate::shell::layout_widths::ResizeBackdrop />
        </SidebarProvider>
    }
}

/// Keep occluded shell regions non-focusable (`inert` + `aria-hidden`) and skip-link hidden
/// while Desktop `WorkspaceLoginGate` blocks the viewport, operating on descendants inside
/// `.ob-app-shell` so `modal.rs`'s top-level `data-openmybot-modal-inert` cleanup never strips it.
#[inline(never)]
fn install_gate_background_inert(
    login_gate: WorkspaceLoginGateControl,
    location: leptos_router::location::Location,
    caps: Option<crate::runtime_capabilities::RuntimeCapabilitiesDirectory>,
    toast_clear: ToastClearControl,
) {
    let new_bot_modal = use_context::<crate::features::agents::NewBotModalControl>();
    let rail_shortcuts = use_context::<RailShortcutsControl>();
    let onboarding = use_context::<OnboardingControl>();
    let local_confirmation = use_context::<crate::local_confirmation::LocalConfirmationControl>();
    if is_tauri_host() {
        Effect::new(move |was_blocking: Option<bool>| {
            let blocking = login_gate
                .current_state(&location.pathname.get(), caps)
                .is_blocking();
            if blocking && was_blocking != Some(true) {
                // H2: clear transient toasts and close competing overlays whenever the login gate blocks.
                toast_clear.clear_all();
                if let Some(modal) = new_bot_modal {
                    modal.close();
                }
                if let Some(shortcuts) = rail_shortcuts {
                    shortcuts.customize_open.try_set(false);
                }
                if let Some(guide) = onboarding {
                    guide.dismiss();
                }
                if let Some(confirm) = local_confirmation {
                    confirm.close();
                }
            }
            #[cfg(target_arch = "wasm32")]
            if let Some(document) = web_sys::window().and_then(|w| w.document()) {
                if let Ok(Some(skip)) = document.query_selector(".ob-skip-link") {
                    if blocking {
                        _ = skip.set_attribute("hidden", "");
                    } else {
                        _ = skip.remove_attribute("hidden");
                    }
                }
                if let Ok(nodes) = document
                    .query_selector_all(".ob-icon-rail, .ob-sidebar-nav, .ob-workbench-body")
                {
                    use wasm_bindgen::JsCast as _;
                    for idx in 0..nodes.length() {
                        if let Some(el) = nodes
                            .item(idx)
                            .and_then(|node| node.dyn_into::<web_sys::Element>().ok())
                        {
                            if blocking {
                                _ = el.set_attribute("inert", "");
                                _ = el.set_attribute("aria-hidden", "true");
                            } else {
                                _ = el.remove_attribute("inert");
                                _ = el.remove_attribute("aria-hidden");
                            }
                        }
                    }
                }
            }
            blocking
        });
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (
        toast_clear,
        new_bot_modal,
        rail_shortcuts,
        onboarding,
        local_confirmation,
    );
}

/// Zone 1 primary function rail: fixed `/` anchor, 8-choose-6 customizable shortcuts,
/// customize trigger, guide trigger, and merged Settings/Admin gear (`UI spec v5.3`).
#[component]
fn IconRail() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let sidebar = use_sidebar();
    let account = use_shell_account();
    let shortcuts = use_rail_shortcuts();
    let onboarding = use_onboarding();
    let new_bot_modal = crate::features::agents::use_new_bot_modal();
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
    let is_rail = Signal::derive(move || sidebar.state() == "rail");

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
            <For
                each=move || visible.get()
                key=|id| id.id()
                children=move |id| {
                    let loc = location.clone();
                    view! {
                        <a
                            class="ob-rail-control"
                            href=id.href()
                            aria-label=move || id.label(i18n.get_locale()).to_owned()
                            title=move || id.label(i18n.get_locale()).to_owned()
                            aria-current=move || id.is_current(&loc.pathname.get()).then_some("page")
                        >
                            <IconView icon=id.icon() size=IconSize::Navigation />
                        </a>
                    }
                }
            />
            <Show when=move || is_rail.get()>
                {if is_desktop {
                    view! {
                        <button
                            id="rail-new-bot"
                            type="button"
                            class="ob-rail-control ob-rail-new-btn"
                            aria-label=move || t_string!(i18n, shell.new_bot).to_owned()
                            title=move || t_string!(i18n, shell.new_bot).to_owned()
                            on:click=move |_| new_bot_modal.open()
                        >
                            <IconView icon=Icon::Plus size=IconSize::Navigation />
                        </button>
                    }
                    .into_any()
                } else {
                    view! {
                        <a
                            id="rail-new-bot"
                            class="ob-rail-control ob-rail-new-btn"
                            href="/"
                            aria-label=move || t_string!(i18n, shell.nav_chat).to_owned()
                            title=move || t_string!(i18n, shell.nav_chat).to_owned()
                        >
                            <IconView icon=Icon::Plus size=IconSize::Navigation />
                        </a>
                    }
                    .into_any()
                }}
            </Show>
            <div class="ob-rail-footer">
                <button
                    id="rail-customize-trigger"
                    type="button"
                    class="ob-rail-control"
                    aria-label=move || t_string!(i18n, shell.rail_customize).to_owned()
                    title=move || t_string!(i18n, shell.rail_customize).to_owned()
                    aria-expanded=move || shortcuts.customize_open.get().to_string()
                    on:click=move |_| shortcuts.customize_open.set(true)
                >
                    <IconView icon=Icon::LayoutGrid size=IconSize::Navigation />
                </button>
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
                    aria-label=move || t_string!(i18n, shell.nav_settings_admin).to_owned()
                    title=move || t_string!(i18n, shell.nav_settings_admin).to_owned()
                    aria-current=move || {
                        rail_gear_is_current(&loc_gear.pathname.get(), &visible.get())
                            .then_some("page")
                    }
                >
                    <IconView icon=Icon::Settings size=IconSize::Navigation />
                </a>
                <Show when=move || is_rail.get()>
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
    let location = use_location();
    let hide_top_title = Signal::derive(move || {
        matches!(
            location.pathname.get().as_str(),
            "/" | "/approvals" | "/agents" | "/skills"
        )
    });
    view! {
        <Title text=move || title.with(|segments| {
            if segments.is_empty() {
                "Wrok Bot".to_owned()
            } else {
                format!("{} — Wrok Bot", segments.join(" / "))
            }
        }) />
        <div class="ob-shell-identity">
            <Show when=move || !hide_top_title.get()>
                <span class="ob-shell-breadcrumb">{move || title.get().join(" / ")}</span>
            </Show>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rail_shortcuts_parser_preserves_valid_empty_dedups_caps_at_six_and_recovers_corrupt() {
        assert_eq!(RAIL_SHORTCUTS_STORAGE_KEY, "wrokbot.rail.shortcuts.v1");
        assert_eq!(parse_rail_shortcuts("[]"), Vec::<RailShortcutId>::new());
        assert_eq!(
            parse_rail_shortcuts("not-json"),
            DEFAULT_RAIL_SHORTCUTS.to_vec()
        );
        assert_eq!(parse_rail_shortcuts("{}"), DEFAULT_RAIL_SHORTCUTS.to_vec());
        assert_eq!(
            parse_rail_shortcuts(r#"["unknown_only"]"#),
            DEFAULT_RAIL_SHORTCUTS.to_vec()
        );
        assert_eq!(
            parse_rail_shortcuts(
                r#"["skills","approvals","skills","agents","models","memory","connected_accounts","computers","playground"]"#
            ),
            vec![
                RailShortcutId::Skills,
                RailShortcutId::Approvals,
                RailShortcutId::Agents,
                RailShortcutId::Models,
                RailShortcutId::Memory,
                RailShortcutId::ConnectedAccounts,
            ]
        );
    }

    #[test]
    fn rail_shortcuts_role_and_host_filtering_enforces_computers_and_playground_gates() {
        let all = RailShortcutId::ALL;
        let desktop_admin = visible_rail_shortcuts(&all, true, true);
        assert_eq!(desktop_admin.len(), MAX_RAIL_SHORTCUTS);
        let admin_pair = [RailShortcutId::Computers, RailShortcutId::Playground];
        assert_eq!(
            visible_rail_shortcuts(&admin_pair, true, true),
            vec![RailShortcutId::Computers, RailShortcutId::Playground]
        );
        assert_eq!(
            visible_rail_shortcuts(&admin_pair, true, false),
            vec![RailShortcutId::Playground]
        );
        assert!(visible_rail_shortcuts(&admin_pair, false, true).is_empty());
    }

    #[test]
    fn rail_gear_never_duplicates_aria_current_with_pinned_settings_or_admin_shortcuts() {
        let with_models_and_computers = vec![
            RailShortcutId::Approvals,
            RailShortcutId::Models,
            RailShortcutId::Computers,
        ];
        // Pinned shortcut owns `/settings/models` and `/admin/computers` -> gear must NOT be current!
        assert!(RailShortcutId::Models.is_current("/settings/models"));
        assert!(!rail_gear_is_current(
            "/settings/models",
            &with_models_and_computers
        ));
        assert!(RailShortcutId::Computers.is_current("/admin/computers"));
        assert!(!rail_gear_is_current(
            "/admin/computers",
            &with_models_and_computers
        ));
        // Unpinned settings/admin routes activate the single merged gear.
        assert!(rail_gear_is_current(
            "/settings",
            &with_models_and_computers
        ));
        assert!(rail_gear_is_current(
            "/settings/memory",
            &with_models_and_computers
        ));
        assert!(rail_gear_is_current(
            "/admin/boundaries",
            &with_models_and_computers
        ));
        // Even with valid empty shortcuts `[]`, gear owns all `/settings*` and `/admin*` routes.
        assert!(rail_gear_is_current("/settings/models", &[]));
        assert!(rail_gear_is_current("/admin", &[]));
        assert!(!rail_gear_is_current("/approvals", &[]));
        assert!(!rail_gear_is_current("/", &[]));
    }

    #[test]
    fn rail_shortcuts_round_trip_and_control_mutations_work() {
        Owner::new().with(|| {
            let control = RailShortcutsControl::provide();
            assert_eq!(
                control.shortcuts.get_untracked(),
                DEFAULT_RAIL_SHORTCUTS.to_vec()
            );
            control.move_up(RailShortcutId::Skills, true, true);
            assert_eq!(
                control.shortcuts.get_untracked(),
                vec![RailShortcutId::Skills, RailShortcutId::Approvals]
            );
            control.move_down(RailShortcutId::Skills, true, true);
            assert_eq!(
                control.shortcuts.get_untracked(),
                vec![RailShortcutId::Approvals, RailShortcutId::Skills]
            );
            control.toggle(RailShortcutId::Approvals, true, true);
            control.toggle(RailShortcutId::Skills, true, true);
            assert!(control.shortcuts.get_untracked().is_empty());
            assert_eq!(
                serialize_rail_shortcuts(&control.shortcuts.get_untracked()),
                "[]"
            );

            // Hidden unauthorized shortcuts in storage must not deadlock the 6-slot cap.
            control.shortcuts.set(vec![
                RailShortcutId::Approvals,
                RailShortcutId::Skills,
                RailShortcutId::Agents,
                RailShortcutId::Models,
                RailShortcutId::Computers,
                RailShortcutId::Playground,
            ]);
            control.toggle(RailShortcutId::Memory, false, true);
            control.toggle(RailShortcutId::ConnectedAccounts, false, true);
            assert_eq!(
                control.shortcuts.get_untracked(),
                vec![
                    RailShortcutId::Approvals,
                    RailShortcutId::Skills,
                    RailShortcutId::Agents,
                    RailShortcutId::Models,
                    RailShortcutId::Memory,
                    RailShortcutId::ConnectedAccounts,
                ]
            );
            // Unauthorized item cannot be pinned while non-admin.
            control.toggle(RailShortcutId::Approvals, false, true);
            control.toggle(RailShortcutId::Computers, false, true);
            assert!(
                !control
                    .shortcuts
                    .get_untracked()
                    .contains(&RailShortcutId::Computers)
            );

            control.reset_defaults();
            assert_eq!(
                control.shortcuts.get_untracked(),
                DEFAULT_RAIL_SHORTCUTS.to_vec()
            );
        });
    }
}
