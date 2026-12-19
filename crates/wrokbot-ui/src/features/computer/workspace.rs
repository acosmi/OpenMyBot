//! Top-level Zone 4 workbench pane (Browser / Computer and Results) fed by active conversations.
use crate::{
    features::{
        channels::{
            markdown::MarkdownBody,
            run_observation::{OutputPhase, RunObservation},
        },
        computer::{native::NativeComputerSection, viewer::ScreenViewer},
    },
    i18n::{t, t_string, use_i18n},
    icons::Icon,
    primitives::{DialogBody, DialogContent, IconSize, IconView, ResponsiveSheet},
};
use leptos::html;
use leptos::prelude::*;
use leptos_router::hooks::use_location;
use openmybot_contracts::{ids::ThreadId, screen::ScreenSessionTarget};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WorkspaceActivity {
    pub id: String,
    pub label: String,
    pub output: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkspaceTab {
    Results,
    Computer,
}

#[derive(Clone, Copy)]
pub(crate) struct WorkspaceControls {
    pub open: RwSignal<bool>,
    pub tab: RwSignal<WorkspaceTab>,
    pub wide: RwSignal<bool>,
    pub expanded_wide: RwSignal<bool>,
    pub focused_activity_id: RwSignal<Option<String>>,
    desktop_preferred_open: RwSignal<bool>,
    activity: RwSignal<Vec<WorkspaceActivity>>,
    observation: RwSignal<Option<RunObservation>>,
    thread: RwSignal<Option<ThreadId>>,
    target: RwSignal<Option<ScreenSessionTarget>>,
}

impl WorkspaceControls {
    pub(crate) fn new() -> Self {
        Self {
            open: RwSignal::new(false),
            tab: RwSignal::new(WorkspaceTab::Results),
            wide: RwSignal::new(false),
            expanded_wide: RwSignal::new(false),
            focused_activity_id: RwSignal::new(None),
            desktop_preferred_open: RwSignal::new(true),
            activity: RwSignal::new(Vec::new()),
            observation: RwSignal::new(None),
            thread: RwSignal::new(None),
            target: RwSignal::new(None),
        }
    }

    pub(crate) fn show_activity(self, id: Option<String>, tab: WorkspaceTab) {
        self.focused_activity_id.set(id);
        self.tab.set(tab);
        self.open.set(true);
        if self.wide.get_untracked() {
            self.desktop_preferred_open.set(true);
        }
    }

    pub(crate) fn toggle(self) {
        let next = !self.open.get_untracked();
        self.open.set(next);
        if self.wide.get_untracked() {
            self.desktop_preferred_open.set(next);
        }
    }

    fn close_pane(self) {
        self.open.set(false);
        if self.wide.get_untracked() {
            self.desktop_preferred_open.set(false);
        }
    }
}

pub(crate) fn is_workbench_route(pathname: &str) -> bool {
    pathname == "/"
        || pathname == "/bot"
        || pathname == "/channel/new"
        || pathname.starts_with("/channel/")
}

pub(crate) fn should_auto_open_workbench(pathname: &str, has_existing_bot_thread: bool) -> bool {
    if pathname == "/channel/new" {
        return false;
    }
    if pathname.starts_with("/channel/") {
        return true;
    }
    if pathname == "/bot" {
        return has_existing_bot_thread;
    }
    false
}

/// Conversation wrapper; workspace state is owned at the top-level `AppLayout`.
#[component]
pub(crate) fn ConversationWorkspace(children: Children) -> impl IntoView {
    view! { <div class="ob-workspace">{children()}</div> }
}

/// Feeds the active conversation's snapshots into the shell-mounted `WorkbenchPane`.
#[component]
pub(crate) fn ComputerWorkspace(
    activity: Signal<Vec<WorkspaceActivity>>,
    observation: Signal<Option<RunObservation>>,
    thread: Signal<Option<ThreadId>>,
    #[prop(optional, into)] target: MaybeProp<ScreenSessionTarget>,
) -> impl IntoView {
    let controls = expect_context::<WorkspaceControls>();
    let memo_activity = Memo::new(move |_| activity.get());
    let memo_observation = Memo::new(move |_| observation.get());
    let memo_thread = Memo::new(move |_| thread.get());
    let memo_target = Memo::new(move |_| target.get());

    Effect::new(move |_| {
        controls.activity.set(memo_activity.get());
    });
    Effect::new(move |_| {
        controls.observation.set(memo_observation.get());
    });
    Effect::new(move |_| {
        controls.thread.set(memo_thread.get());
    });
    Effect::new(move |_| {
        controls.target.set(memo_target.get());
    });
    on_cleanup(move || {
        let _ = controls.activity.try_set(Vec::new());
        let _ = controls.observation.try_set(None);
        let _ = controls.thread.try_set(None);
        let _ = controls.target.try_set(None);
        let _ = controls.focused_activity_id.try_set(None);
    });
}

/// Flush Zone 4 workbench pane mounted inside `.ob-workbench-body`.
#[component]
pub(crate) fn WorkbenchPane(is_workbench_route: Signal<bool>) -> impl IntoView {
    let i18n = use_i18n();
    let controls = expect_context::<WorkspaceControls>();
    let inline = Signal::derive(move || {
        is_workbench_route.get() && controls.wide.get() && controls.open.get()
    });
    let screen_active = Signal::derive(move || {
        is_workbench_route.get()
            && controls.open.get()
            && controls.tab.get() == WorkspaceTab::Computer
    });
    let results_active = Signal::derive(move || {
        is_workbench_route.get()
            && controls.open.get()
            && controls.tab.get() == WorkspaceTab::Results
    });

    view! {
        <div
            class="ob-pane ob-third-pane"
            data-expanded=move || (controls.wide.get() && controls.expanded_wide.get()).then_some("true")
        >
            <ResponsiveSheet
                id="run-workspace"
                open=controls.open
                inline
                on_close=UnsyncCallback::new(move |()| {
                    if controls.wide.get_untracked() {
                        controls.desktop_preferred_open.set(false);
                    }
                    focus_workspace_control_later("workspace-open");
                })
            >
                <DialogContent
                    title=move || t_string!(i18n, computer.workspace).to_owned()
                    show_close_button=false
                >
                    <header
                        class="ob-pane-header"
                        on:mousedown=crate::api::desktop_chrome::start_drag
                    >
                        <div
                            role="tablist"
                            aria-label=move || t_string!(i18n, computer.workspace).to_owned()
                            on:keydown=move |event| {
                                let tab = match event.key().as_str() {
                                    "ArrowLeft" | "ArrowRight" => Some(
                                        if controls.tab.get_untracked() == WorkspaceTab::Computer {
                                            WorkspaceTab::Results
                                        } else {
                                            WorkspaceTab::Computer
                                        },
                                    ),
                                    "Home" => Some(WorkspaceTab::Computer),
                                    "End" => Some(WorkspaceTab::Results),
                                    _ => None,
                                };
                                if let Some(tab) = tab {
                                    event.prevent_default();
                                    controls.tab.set(tab);
                                    focus_workspace_control(if tab == WorkspaceTab::Computer {
                                        "workspace-computer-tab"
                                    } else {
                                        "workspace-results-tab"
                                    });
                                }
                            }
                        >
                            <button
                                type="button"
                                role="tab"
                                id="workspace-computer-tab"
                                aria-controls="workspace-computer"
                                tabindex=move || if controls.tab.get() == WorkspaceTab::Computer { 0 } else { -1 }
                                aria-selected=move || (controls.tab.get() == WorkspaceTab::Computer).to_string()
                                on:click=move |_| controls.tab.set(WorkspaceTab::Computer)
                            >
                                {move || t!(i18n, computer.tab_browser_computer)}
                            </button>
                            <button
                                type="button"
                                role="tab"
                                id="workspace-results-tab"
                                aria-controls="workspace-results"
                                tabindex=move || if controls.tab.get() == WorkspaceTab::Results { 0 } else { -1 }
                                aria-selected=move || (controls.tab.get() == WorkspaceTab::Results).to_string()
                                on:click=move |_| controls.tab.set(WorkspaceTab::Results)
                            >
                                {move || t!(i18n, computer.tab_results)}
                            </button>
                        </div>
                        <div class="ob-pane-actions">
                            <Show when=move || controls.wide.get()>
                                <button
                                    type="button"
                                    class="ob-pane-icon-btn"
                                    aria-label=move || {
                                        if controls.expanded_wide.get() {
                                            t_string!(i18n, shell.collapse_third_pane).to_owned()
                                        } else {
                                            t_string!(i18n, shell.expand_third_pane).to_owned()
                                        }
                                    }
                                    aria-pressed=move || controls.expanded_wide.get().to_string()
                                    on:click=move |_| controls.expanded_wide.update(|wide| *wide = !*wide)
                                >
                                    <Show
                                        when=move || controls.expanded_wide.get()
                                        fallback=move || view! { <IconView icon=Icon::Maximize2 size=IconSize::Inline /> }
                                    >
                                        <IconView icon=Icon::Minimize2 size=IconSize::Inline />
                                    </Show>
                                </button>
                            </Show>
                            <button
                                type="button"
                                class="ob-pane-icon-btn"
                                aria-label=move || t_string!(i18n, common.close).to_owned()
                                on:click=move |_| {
                                    controls.close_pane();
                                    focus_workspace_control_later("workspace-open");
                                }
                            >
                                <IconView icon=Icon::PanelRight size=IconSize::Inline />
                            </button>
                        </div>
                    </header>
                    <DialogBody>
                        <section
                            id="workspace-computer"
                            role="tabpanel"
                            aria-labelledby="workspace-computer-tab"
                            hidden=move || controls.tab.get() != WorkspaceTab::Computer
                        >
                            <div class="ob-computer-bar">
                                <span class="ob-computer-target-pill">
                                    <IconView icon=Icon::Monitor size=IconSize::Inline />
                                    <span>
                                        {move || match controls.target.get() {
                                            Some(target) => target.computer_id.as_str().to_owned(),
                                            None => t_string!(i18n, computer.target_idle).to_owned(),
                                        }}
                                    </span>
                                </span>
                                <span class="ob-computer-target-pill">
                                    {move || t!(i18n, computer.status_readonly)}
                                </span>
                            </div>
                            <div class="ob-computer-stage">
                                <Show
                                    when=move || controls.target.get().is_some()
                                    fallback=move || view! {
                                        <span class="text-fg-muted" aria-hidden="true">
                                            <IconView icon=Icon::Monitor size=IconSize::Navigation />
                                        </span>
                                        <p class="ob-computer-empty-hint">
                                            {move || t!(i18n, computer.empty_hint)}
                                        </p>
                                    }
                                >
                                    <ScreenViewer
                                        target=controls.target.into()
                                        active=screen_active
                                    />
                                </Show>
                            </div>
                            <NativeComputerSection
                                thread=controls.thread.into()
                                observation=controls.observation.into()
                                active=screen_active
                            />
                        </section>
                        <section
                            id="workspace-results"
                            role="tabpanel"
                            aria-labelledby="workspace-results-tab"
                            hidden=move || controls.tab.get() != WorkspaceTab::Results
                        >
                            <h3>{move || t!(i18n, computer.run_result)}</h3>
                            <Show when=move || controls.observation.get().is_none()>
                                <p class="ob-computer-empty-hint">
                                    {move || t!(i18n, computer.no_current_output)}
                                </p>
                            </Show>
                            <For
                                each=move || {
                                    controls
                                        .observation
                                        .get()
                                        .map(|row| row.run)
                                        .into_iter()
                                        .collect::<Vec<_>>()
                                }
                                key=|run| run.clone()
                                children=move |run| view! {
                                    <CurrentRunResult
                                        run
                                        observation=controls.observation.into()
                                        thread=controls.thread.into()
                                    />
                                }
                            />
                            {crate::features::channels::run_artifacts::run_artifacts_section(
                                results_active,
                                controls.thread.into(),
                                controls.observation.into(),
                            )}
                            <Show when=move || !controls.activity.with(Vec::is_empty)>
                                <h3>{move || t!(i18n, computer.activity_title)}</h3>
                                <For
                                    each=move || controls.activity.get()
                                    key=|item| (item.id.clone(), item.label.clone(), item.output.clone())
                                    children=move |item| {
                                        let item_id = item.id;
                                        view! {
                                            <details
                                                class="ob-workspace-event"
                                                open=move || {
                                                    controls.focused_activity_id.get().as_deref()
                                                        == Some(item_id.as_str())
                                                }
                                            >
                                                <summary>{item.label}</summary>
                                                <pre>{item.output}</pre>
                                            </details>
                                        }
                                    }
                                />
                            </Show>
                        </section>
                    </DialogBody>
                </DialogContent>
            </ResponsiveSheet>
        </div>
    }
}

#[component]
fn CurrentRunResult(
    run: openmybot_contracts::ids::RunId,
    observation: Signal<Option<RunObservation>>,
    thread: Signal<Option<ThreadId>>,
) -> impl IntoView {
    let i18n = use_i18n();
    let identity = StoredValue::new(run.clone());
    let current = Signal::derive(move || {
        observation
            .get()
            .filter(|row| row.run == identity.get_value())
    });
    let phase = Signal::derive(move || {
        current
            .get()
            .map_or(OutputPhase::UnobservedTerminal, |row| row.phase)
    });
    let text = Signal::derive(move || current.get().map_or_else(String::new, |row| row.text));
    view! {
        <code data-result-run=run.as_str().to_owned()>{run.as_str().to_owned()}</code>
        <p class="ob-page-intro" data-run-phase=move || format!("{:?}", phase.get())>{move || phase_label(phase.get())}</p>
        <Show
            when=move || !text.get().trim().is_empty()
            fallback=move || view! { <p class="ob-computer-empty-hint">{t!(i18n, computer.no_current_output)}</p> }
        >
            <div data-current-run-output="">{move || view! { <MarkdownBody content=text.get()/> }}</div>
        </Show>
        <Show when=move || phase.get() == OutputPhase::Unknown>
            {move || thread.get().map(|thread| view! {
                <crate::features::approvals::unknown::UnknownFacts thread run=identity.get_value()/>
            })}
        </Show>
    }
}

pub(crate) fn install_workbench_route_policy(
    controls: WorkspaceControls,
    has_existing_bot_thread: Signal<bool>,
) {
    let location = use_location();
    Effect::new(move |previous: Option<(String, bool, bool)>| {
        let pathname = location.pathname.get();
        let wide = controls.wide.get();
        let existing_bot = has_existing_bot_thread.get();
        let workbench = is_workbench_route(&pathname);
        let auto_open = should_auto_open_workbench(&pathname, existing_bot);
        if !workbench {
            controls.open.set(false);
            controls.expanded_wide.set(false);
        } else if !wide {
            let narrowed = previous.as_ref().is_some_and(|(_, was_wide, _)| *was_wide);
            let route_changed = previous
                .as_ref()
                .is_none_or(|(prev, _, _)| prev != &pathname);
            if narrowed || route_changed {
                controls.open.set(false);
            }
            controls.expanded_wide.set(false);
        } else {
            let route_changed = previous
                .as_ref()
                .is_none_or(|(prev, _, _)| prev != &pathname);
            let became_wide = previous.as_ref().is_none_or(|(_, was_wide, _)| !*was_wide);
            let bot_resolved = previous
                .as_ref()
                .is_some_and(|(prev, _, was_bot)| prev == &pathname && !*was_bot && existing_bot);
            if route_changed || became_wide || bot_resolved {
                if auto_open {
                    controls
                        .open
                        .set(controls.desktop_preferred_open.get_untracked());
                } else if route_changed {
                    controls.open.set(false);
                }
            }
        }
        (pathname, wide, existing_bot)
    });
}

pub(crate) fn install_workbench_geometry(root: NodeRef<html::Div>, controls: WorkspaceControls) {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::{JsCast as _, closure::Closure};
        Effect::new(move |_| {
            let Some(element) = root.get() else {
                return;
            };
            let update = move || {
                if controls.wide.try_get_untracked().is_none() {
                    return;
                }
                let viewport = web_sys::window()
                    .and_then(|window| window.inner_width().ok())
                    .and_then(|value| value.as_f64())
                    .unwrap_or(0.0);
                if let Some(element) = root.try_get().flatten() {
                    controls.wide.set(fits_inline(
                        viewport,
                        element.get_bounding_client_rect().width(),
                    ));
                }
            };
            update();
            let callback =
                Closure::<dyn FnMut(js_sys::Array, web_sys::ResizeObserver)>::new(move |_, _| {
                    update()
                });
            if let Ok(observer) = web_sys::ResizeObserver::new(callback.as_ref().unchecked_ref()) {
                observer.observe(&element);
                if let Some(document) = web_sys::window()
                    .and_then(|window| window.document())
                    .and_then(|document| document.document_element())
                {
                    observer.observe(&document);
                }
                let observer_state = StoredValue::new_local(Some((observer, callback)));
                on_cleanup(move || {
                    observer_state.update_value(|state| {
                        if let Some((observer, _callback)) = state.take() {
                            observer.disconnect();
                        }
                    })
                });
            }
        });
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (root, controls, fits_inline);
}

fn focus_workspace_control(id: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast as _;
        if let Some(element) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id(id))
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = element.focus();
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = id;
}

fn focus_workspace_control_later(id: &'static str) {
    #[cfg(target_arch = "wasm32")]
    leptos::task::spawn_local_scoped_with_cancellation(async move {
        leptos::task::tick().await;
        focus_workspace_control(id);
    });
    #[cfg(not(target_arch = "wasm32"))]
    let _ = id;
}

fn phase_label(phase: OutputPhase) -> String {
    let i18n = use_i18n();
    match phase {
        OutputPhase::Running => t_string!(i18n, computer.run_active).to_owned(),
        OutputPhase::UnobservedTerminal => {
            t_string!(i18n, computer.run_terminal_unobserved).to_owned()
        }
        OutputPhase::Succeeded => t_string!(i18n, computer.run_ended).to_owned(),
        OutputPhase::Failed => t_string!(i18n, computer.run_failed).to_owned(),
        OutputPhase::Cancelled => t_string!(i18n, computer.run_cancelled).to_owned(),
        OutputPhase::Unknown => t_string!(i18n, admin.unknown_title).to_owned(),
    }
}

fn fits_inline(viewport: f64, available: f64) -> bool {
    viewport > 1100.0 && available - (viewport * 0.34).clamp(360.0, 560.0) >= 540.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn side_panel_requires_frozen_breakpoint_and_real_main_width() {
        assert!(!fits_inline(1100.0, 1100.0));
        assert!(!fits_inline(1101.0, 815.0));
        assert!(fits_inline(1280.0, 994.0));
        assert!(fits_inline(1440.0, 1154.0));
        assert!(fits_inline(1440.0, 1030.0));
        assert!(!fits_inline(1440.0, 1029.0));
        assert!(fits_inline(1800.0, 1514.0));
    }

    #[test]
    fn workbench_route_and_auto_open_policy_follow_p1() {
        assert!(is_workbench_route("/"));
        assert!(is_workbench_route("/bot"));
        assert!(is_workbench_route("/channel/new"));
        assert!(is_workbench_route("/channel/ch-123"));
        assert!(!is_workbench_route("/approvals"));
        assert!(!is_workbench_route("/agents"));
        assert!(!is_workbench_route("/skills"));
        assert!(!is_workbench_route("/settings"));
        assert!(!is_workbench_route("/admin"));

        assert!(!should_auto_open_workbench("/", false));
        assert!(!should_auto_open_workbench("/channel/new", false));
        assert!(should_auto_open_workbench("/channel/ch-123", false));
        assert!(!should_auto_open_workbench("/bot", false));
        assert!(should_auto_open_workbench("/bot", true));
    }
}
