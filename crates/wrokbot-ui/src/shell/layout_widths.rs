//! Resizable desktop pane widths (`UI spec v5.3 V53-14`, `spec revision R496`).
//!
//! Pure width solver, closed `localStorage` codec (`wrokbot.layout.widths.v1`), CSSOM root
//! variable writer (strict CSP `style-src 'self'`, zero HTML `style="..."`), accessible
//! `role="separator"` seam handles, and drag backdrop.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast as _, closure::Closure};

/// Closed `localStorage` key storing user-resized desktop pane widths.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) const LAYOUT_WIDTHS_STORAGE_KEY: &str = "wrokbot.layout.widths.v1";

pub(crate) const RAIL_W: f64 = 52.0;
pub(crate) const OUTER_BEZEL_W: f64 = 4.0;
pub(crate) const RIGHT_SEAM_W: f64 = 8.0;
pub(crate) const CENTER_FLOOR: f64 = 420.0;

pub(crate) const SIDEBAR_MIN: f64 = 200.0;
pub(crate) const SIDEBAR_MAX: f64 = 420.0;
pub(crate) const SIDEBAR_DEFAULT: f64 = 248.0;

pub(crate) const THIRD_MIN: f64 = 280.0;
pub(crate) const THIRD_MAX_NORMAL: f64 = 560.0;
pub(crate) const THIRD_MAX_EXPANDED: f64 = 720.0;
const KEYBOARD_STEP: f64 = 16.0;

/// Which desktop seam a resize handle controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResizeSide {
    /// Seam between Zone 2 sidebar and Zone 3 main canvas.
    Sidebar,
    /// Seam between Zone 3 main canvas and Zone 4 inline workbench pane.
    ThirdPane,
}

/// Persisted user overrides (`None` means use responsive default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredLayoutWidths {
    pub(crate) sidebar_w: Option<f64>,
    pub(crate) third_pane_w: Option<f64>,
}

/// Clamped runtime geometry for Zone 2 and Zone 4 at the current viewport.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct EffectiveLayoutWidths {
    pub(crate) sidebar_w: f64,
    pub(crate) third_pane_w: f64,
    pub(crate) sidebar_min: f64,
    pub(crate) sidebar_max: f64,
    pub(crate) third_min: f64,
    pub(crate) third_max: f64,
    pub(crate) show_sidebar_handle: bool,
    pub(crate) show_third_handle: bool,
}

fn sanitize_positive_finite(value: Option<f64>) -> Option<f64> {
    value.filter(|v| v.is_finite() && *v > 0.0)
}

/// Decode stored layout widths, recovering cleanly to defaults on corrupt or unknown fields.
#[must_use]
pub(crate) fn parse_stored_widths(raw: &str) -> StoredLayoutWidths {
    let Ok(parsed) = serde_json::from_str::<StoredLayoutWidths>(raw) else {
        return StoredLayoutWidths::default();
    };
    StoredLayoutWidths {
        sidebar_w: sanitize_positive_finite(parsed.sidebar_w),
        third_pane_w: sanitize_positive_finite(parsed.third_pane_w),
    }
}

/// Encode stored layout widths as compact JSON.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[must_use]
pub(crate) fn encode_stored_widths(widths: StoredLayoutWidths) -> Option<String> {
    serde_json::to_string(&StoredLayoutWidths {
        sidebar_w: sanitize_positive_finite(widths.sidebar_w),
        third_pane_w: sanitize_positive_finite(widths.third_pane_w),
    })
    .ok()
}

/// Default Zone 4 width for the given viewport and expand toggle.
#[must_use]
pub(crate) fn default_third_width(viewport: f64, expanded_wide: bool) -> f64 {
    if expanded_wide {
        (viewport * 0.45).clamp(460.0, THIRD_MAX_EXPANDED)
    } else {
        (viewport * 0.34).clamp(360.0, THIRD_MAX_NORMAL)
    }
}

fn third_cap(expanded_wide: bool) -> f64 {
    if expanded_wide {
        THIRD_MAX_EXPANDED
    } else {
        THIRD_MAX_NORMAL
    }
}

/// Jointly clamp Zone 2 and Zone 4 widths while preserving the `420px` center floor across all
/// three viewport tiers (`<=700`, `701..=1100`, `>1100`).
#[must_use]
pub(crate) fn compute_effective_widths(
    viewport: f64,
    sidebar_open: bool,
    third_inline_open: bool,
    expanded_wide: bool,
    stored_sidebar: Option<f64>,
    stored_third: Option<f64>,
) -> EffectiveLayoutWidths {
    let default_third = default_third_width(viewport, expanded_wide);
    let max_third_cap = third_cap(expanded_wide);
    let clean_sidebar = sanitize_positive_finite(stored_sidebar);
    let clean_third = sanitize_positive_finite(stored_third);

    if !viewport.is_finite() || viewport <= 700.0 {
        return EffectiveLayoutWidths {
            sidebar_w: SIDEBAR_DEFAULT,
            third_pane_w: default_third,
            sidebar_min: SIDEBAR_MIN,
            sidebar_max: SIDEBAR_MAX,
            third_min: THIRD_MIN,
            third_max: max_third_cap,
            show_sidebar_handle: false,
            show_third_handle: false,
        };
    }

    if viewport <= 1100.0 || !third_inline_open {
        let budget = (viewport - RAIL_W - OUTER_BEZEL_W - CENTER_FLOOR).max(SIDEBAR_MIN);
        let sidebar_max = budget.clamp(SIDEBAR_MIN, SIDEBAR_MAX);
        let sidebar_w = clean_sidebar
            .unwrap_or(SIDEBAR_DEFAULT)
            .clamp(SIDEBAR_MIN, sidebar_max);
        return EffectiveLayoutWidths {
            sidebar_w,
            third_pane_w: clean_third
                .unwrap_or(default_third)
                .clamp(THIRD_MIN, max_third_cap),
            sidebar_min: SIDEBAR_MIN,
            sidebar_max,
            third_min: THIRD_MIN,
            third_max: max_third_cap,
            show_sidebar_handle: sidebar_open,
            show_third_handle: false,
        };
    }

    let budget = (viewport - RAIL_W - OUTER_BEZEL_W - RIGHT_SEAM_W - CENTER_FLOOR).max(0.0);
    if !sidebar_open {
        let third_max = budget.clamp(THIRD_MIN, max_third_cap);
        let third_pane_w = clean_third
            .unwrap_or(default_third)
            .clamp(THIRD_MIN, third_max);
        return EffectiveLayoutWidths {
            sidebar_w: SIDEBAR_DEFAULT,
            third_pane_w,
            sidebar_min: SIDEBAR_MIN,
            sidebar_max: SIDEBAR_MAX,
            third_min: THIRD_MIN,
            third_max,
            show_sidebar_handle: false,
            show_third_handle: true,
        };
    }

    let raw_sidebar = clean_sidebar
        .unwrap_or(SIDEBAR_DEFAULT)
        .clamp(SIDEBAR_MIN, SIDEBAR_MAX);
    let raw_third = clean_third
        .unwrap_or(default_third)
        .clamp(THIRD_MIN, max_third_cap);

    let (sidebar_w, third_pane_w) = if raw_sidebar + raw_third <= budget {
        (raw_sidebar, raw_third)
    } else {
        let shrunk_third = (budget - raw_sidebar).clamp(THIRD_MIN, max_third_cap);
        let shrunk_sidebar = if raw_sidebar + shrunk_third <= budget {
            raw_sidebar
        } else {
            (budget - shrunk_third).clamp(SIDEBAR_MIN, SIDEBAR_MAX)
        };
        (shrunk_sidebar, shrunk_third)
    };

    let sidebar_max = (budget - third_pane_w).clamp(SIDEBAR_MIN, SIDEBAR_MAX);
    let third_max = (budget - sidebar_w).clamp(THIRD_MIN, max_third_cap);

    EffectiveLayoutWidths {
        sidebar_w,
        third_pane_w,
        sidebar_min: SIDEBAR_MIN,
        sidebar_max,
        third_min: THIRD_MIN,
        third_max,
        show_sidebar_handle: true,
        show_third_handle: true,
    }
}

/// Compute the clamped target width for one pointer drag delta.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn compute_drag_width(
    side: ResizeSide,
    start_x: f64,
    start_width: f64,
    client_x: f64,
    effective: EffectiveLayoutWidths,
) -> f64 {
    let delta = client_x - start_x;
    match side {
        ResizeSide::Sidebar => {
            (start_width + delta).clamp(effective.sidebar_min, effective.sidebar_max)
        }
        ResizeSide::ThirdPane => {
            (start_width - delta).clamp(effective.third_min, effective.third_max)
        }
    }
}

/// Active pointer drag state (only `Some` while a seam press/drag is active).
#[derive(Clone, Copy, Debug, PartialEq)]
struct ActiveDrag {
    side: ResizeSide,
    start_x: f64,
    start_width: f64,
    start_eff: EffectiveLayoutWidths,
    moved: bool,
}

#[cfg(any(target_arch = "wasm32", test))]
const DRAG_THRESHOLD_PX: f64 = 3.0;

#[cfg(any(target_arch = "wasm32", test))]
fn crosses_drag_threshold(start_x: f64, client_x: f64) -> bool {
    (client_x - start_x).abs() >= DRAG_THRESHOLD_PX
}

#[cfg(target_arch = "wasm32")]
type DragListenerGuard = (
    web_sys::Window,
    Closure<dyn FnMut(web_sys::PointerEvent)>,
    Closure<dyn FnMut(web_sys::PointerEvent)>,
);

/// App-owned desktop pane width controller shared by `AppLayout`, `AppSidebar`, and `WorkbenchPane`.
#[derive(Clone, Copy)]
pub(crate) struct LayoutWidthsControl {
    pub(crate) viewport: RwSignal<f64>,
    pub(crate) stored: RwSignal<StoredLayoutWidths>,
    pub(crate) sidebar_open: Signal<bool>,
    pub(crate) third_inline_open: Signal<bool>,
    pub(crate) expanded_wide: RwSignal<bool>,
    pub(crate) dragging: RwSignal<Option<ResizeSide>>,
    active_drag: RwSignal<Option<ActiveDrag>>,
    #[cfg(target_arch = "wasm32")]
    listeners: StoredValue<Option<DragListenerGuard>, LocalStorage>,
}

impl LayoutWidthsControl {
    /// Provide the controller in `AppLayout` after `WorkspaceControls::new()`.
    pub(crate) fn provide(
        sidebar_open: Signal<bool>,
        third_inline_open: Signal<bool>,
        expanded_wide: RwSignal<bool>,
    ) -> Self {
        let initial_viewport = current_viewport_width();
        let initial_stored = read_storage_raw()
            .as_deref()
            .map(parse_stored_widths)
            .unwrap_or_default();
        let control = Self {
            viewport: RwSignal::new(initial_viewport),
            stored: RwSignal::new(initial_stored),
            sidebar_open,
            third_inline_open,
            expanded_wide,
            dragging: RwSignal::new(None),
            active_drag: RwSignal::new(None),
            #[cfg(target_arch = "wasm32")]
            listeners: StoredValue::new_local(None),
        };
        provide_context(control);
        control.install_sync_effects();
        control
    }

    fn install_sync_effects(self) {
        Effect::new(move |_| {
            let eff = self.effective();
            apply_css_vars(eff);
            // Cancel an active press/drag cleanly if shrinking crossed a breakpoint into Sheet mode.
            if let Some(side) = self.active_drag.get_untracked().map(|drag| drag.side) {
                let valid = match side {
                    ResizeSide::Sidebar => eff.show_sidebar_handle,
                    ResizeSide::ThirdPane => eff.show_third_handle,
                };
                if !valid {
                    self.cancel_drag();
                }
            }
        });
        on_cleanup(move || self.cancel_drag());

        #[cfg(target_arch = "wasm32")]
        {
            Effect::new(move |_| {
                let Some(window) = web_sys::window() else {
                    return;
                };
                let cb = Closure::<dyn FnMut()>::new(move || {
                    if self.viewport.try_get_untracked().is_some() {
                        self.viewport.set(current_viewport_width());
                    }
                });
                let _ =
                    window.add_event_listener_with_callback("resize", cb.as_ref().unchecked_ref());
                let guard = StoredValue::new_local(Some((window, cb)));
                on_cleanup(move || {
                    guard.update_value(|slot| {
                        if let Some((window, cb)) = slot.take() {
                            let _ = window.remove_event_listener_with_callback(
                                "resize",
                                cb.as_ref().unchecked_ref(),
                            );
                        }
                    });
                });
            });
        }
    }

    /// Tracked effective widths for the current viewport and panel state.
    #[must_use]
    pub(crate) fn effective(self) -> EffectiveLayoutWidths {
        let stored = self.stored.get();
        compute_effective_widths(
            self.viewport.get(),
            self.sidebar_open.get(),
            self.third_inline_open.get(),
            self.expanded_wide.get(),
            stored.sidebar_w,
            stored.third_pane_w,
        )
    }

    /// Untracked effective widths for event handlers.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    #[must_use]
    pub(crate) fn effective_untracked(self) -> EffectiveLayoutWidths {
        let stored = self.stored.get_untracked();
        compute_effective_widths(
            self.viewport.get_untracked(),
            self.sidebar_open.get_untracked(),
            self.third_inline_open.get_untracked(),
            self.expanded_wide.get_untracked(),
            stored.sidebar_w,
            stored.third_pane_w,
        )
    }

    /// Clear ONLY the reset side's stored override and immediately re-solve BOTH CSS variables
    /// so resetting one seam never breaks the `420px` center floor.
    pub(crate) fn reset_side(self, side: ResizeSide) {
        self.stored.update(|stored| match side {
            ResizeSide::Sidebar => stored.sidebar_w = None,
            ResizeSide::ThirdPane => stored.third_pane_w = None,
        });
        let eff = self.effective_untracked();
        apply_css_vars(eff);
        persist_stored_widths(self.stored.get_untracked());
    }

    /// Apply a keyboard resize step (`delta`, or exact `target`).
    pub(crate) fn set_side_width(self, side: ResizeSide, width: f64) {
        let eff = self.effective_untracked();
        let clamped = match side {
            ResizeSide::Sidebar => width.clamp(eff.sidebar_min, eff.sidebar_max),
            ResizeSide::ThirdPane => width.clamp(eff.third_min, eff.third_max),
        };
        self.stored.update(|stored| match side {
            ResizeSide::Sidebar => stored.sidebar_w = Some(clamped),
            ResizeSide::ThirdPane => stored.third_pane_w = Some(clamped),
        });
        let next = self.effective_untracked();
        apply_css_vars(next);
        persist_stored_widths(self.stored.get_untracked());
    }

    /// Start dragging one seam (`pointerdown`); cancels any prior listeners cleanly.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn start_drag(self, side: ResizeSide, client_x: f64) {
        self.cancel_drag();
        let eff = self.effective_untracked();
        let start_width = match side {
            ResizeSide::Sidebar => {
                if !eff.show_sidebar_handle {
                    return;
                }
                eff.sidebar_w
            }
            ResizeSide::ThirdPane => {
                if !eff.show_third_handle {
                    return;
                }
                eff.third_pane_w
            }
        };
        self.active_drag.set(Some(ActiveDrag {
            side,
            start_x: client_x,
            start_width,
            start_eff: eff,
            moved: false,
        }));

        #[cfg(target_arch = "wasm32")]
        if let Some(window) = web_sys::window() {
            let on_move = Closure::<dyn FnMut(web_sys::PointerEvent)>::new(
                move |ev: web_sys::PointerEvent| {
                    let Some(mut drag) = self.active_drag.try_get_untracked().flatten() else {
                        return;
                    };
                    let client_x = f64::from(ev.client_x());
                    if !drag.moved {
                        if !crosses_drag_threshold(drag.start_x, client_x) {
                            return;
                        }
                        drag.moved = true;
                        self.active_drag.try_set(Some(drag));
                        self.dragging.try_set(Some(drag.side));
                    }
                    let next = compute_drag_width(
                        drag.side,
                        drag.start_x,
                        drag.start_width,
                        client_x,
                        drag.start_eff,
                    );
                    self.stored.update(|stored| match drag.side {
                        ResizeSide::Sidebar => stored.sidebar_w = Some(next),
                        ResizeSide::ThirdPane => stored.third_pane_w = Some(next),
                    });
                    apply_css_vars(self.effective_untracked());
                },
            );
            let on_end = Closure::<dyn FnMut(web_sys::PointerEvent)>::new(
                move |_: web_sys::PointerEvent| {
                    if self
                        .active_drag
                        .try_get_untracked()
                        .flatten()
                        .is_some_and(|drag| drag.moved)
                    {
                        persist_stored_widths(self.stored.get_untracked());
                    }
                    self.cancel_drag();
                },
            );
            let _ = window
                .add_event_listener_with_callback("pointermove", on_move.as_ref().unchecked_ref());
            let _ = window
                .add_event_listener_with_callback("pointerup", on_end.as_ref().unchecked_ref());
            let _ = window
                .add_event_listener_with_callback("pointercancel", on_end.as_ref().unchecked_ref());
            self.listeners.set_value(Some((window, on_move, on_end)));
        }
    }

    /// Stop dragging and detach temporary window listeners.
    pub(crate) fn cancel_drag(self) {
        self.active_drag.try_set(None);
        self.dragging.try_set(None);
        #[cfg(target_arch = "wasm32")]
        self.listeners.update_value(|slot| {
            if let Some((window, on_move, on_end)) = slot.take() {
                let _ = window.remove_event_listener_with_callback(
                    "pointermove",
                    on_move.as_ref().unchecked_ref(),
                );
                let _ = window.remove_event_listener_with_callback(
                    "pointerup",
                    on_end.as_ref().unchecked_ref(),
                );
                let _ = window.remove_event_listener_with_callback(
                    "pointercancel",
                    on_end.as_ref().unchecked_ref(),
                );
            }
        });
    }
}

/// Accessible vertical seam handle between desktop panes (`role="separator"`).
#[component]
pub(crate) fn PaneResizeHandle(
    side: ResizeSide,
    #[prop(into)] aria_label: TextProp,
) -> impl IntoView {
    let Some(control) = use_context::<LayoutWidthsControl>() else {
        return ().into_any();
    };
    let is_sidebar = matches!(side, ResizeSide::Sidebar);
    let is_dragging = Signal::derive(move || control.dragging.get() == Some(side));
    let val_now = Signal::derive(move || {
        let eff = control.effective();
        match side {
            ResizeSide::Sidebar => eff.sidebar_w.round() as i64,
            ResizeSide::ThirdPane => eff.third_pane_w.round() as i64,
        }
    });
    let val_min = Signal::derive(move || {
        let eff = control.effective();
        match side {
            ResizeSide::Sidebar => eff.sidebar_min.round() as i64,
            ResizeSide::ThirdPane => eff.third_min.round() as i64,
        }
    });
    let val_max = Signal::derive(move || {
        let eff = control.effective();
        match side {
            ResizeSide::Sidebar => eff.sidebar_max.round() as i64,
            ResizeSide::ThirdPane => eff.third_max.round() as i64,
        }
    });
    view! {
        <div
            role="separator"
            tabindex="0"
            aria-orientation="vertical"
            aria-label=move || aria_label.get()
            aria-valuemin=move || val_min.get()
            aria-valuemax=move || val_max.get()
            aria-valuenow=move || val_now.get()
            class="ob-resize-handle"
            class:ob-resize-handle--sidebar=is_sidebar
            data-dragging=move || is_dragging.get().then_some("true")
            on:mousedown=move |event: leptos::ev::MouseEvent| {
                // Keep macOS titlebar drag (`desktop_chrome.rs`) from hijacking seam presses.
                event.prevent_default();
                event.stop_propagation();
            }
            on:pointerdown=move |event: leptos::ev::PointerEvent| {
                if event.button() != 0 {
                    return;
                }
                event.prevent_default();
                event.stop_propagation();
                control.start_drag(side, f64::from(event.client_x()));
            }
            on:dblclick=move |event: leptos::ev::MouseEvent| {
                event.prevent_default();
                event.stop_propagation();
                control.reset_side(side);
            }
            on:keydown=move |event: leptos::ev::KeyboardEvent| {
                let eff = control.effective_untracked();
                let current = match side {
                    ResizeSide::Sidebar => eff.sidebar_w,
                    ResizeSide::ThirdPane => eff.third_pane_w,
                };
                match event.key().as_str() {
                    "ArrowLeft" => {
                        event.prevent_default();
                        let next = match side {
                            ResizeSide::Sidebar => current - KEYBOARD_STEP,
                            ResizeSide::ThirdPane => current + KEYBOARD_STEP,
                        };
                        control.set_side_width(side, next);
                    }
                    "ArrowRight" => {
                        event.prevent_default();
                        let next = match side {
                            ResizeSide::Sidebar => current + KEYBOARD_STEP,
                            ResizeSide::ThirdPane => current - KEYBOARD_STEP,
                        };
                        control.set_side_width(side, next);
                    }
                    "Home" => {
                        event.prevent_default();
                        let min = match side {
                            ResizeSide::Sidebar => eff.sidebar_min,
                            ResizeSide::ThirdPane => eff.third_min,
                        };
                        control.set_side_width(side, min);
                    }
                    "End" => {
                        event.prevent_default();
                        let max = match side {
                            ResizeSide::Sidebar => eff.sidebar_max,
                            ResizeSide::ThirdPane => eff.third_max,
                        };
                        control.set_side_width(side, max);
                    }
                    "Enter" => {
                        event.prevent_default();
                        control.reset_side(side);
                    }
                    _ => {}
                }
            }
        />
    }
    .into_any()
}

/// Full-viewport transparent backdrop rendered only while dragging so iframes/webviews cannot
/// swallow `pointermove` / `pointerup`.
#[component]
pub(crate) fn ResizeBackdrop() -> impl IntoView {
    let Some(control) = use_context::<LayoutWidthsControl>() else {
        return ().into_any();
    };
    view! {
        <Show when=move || control.dragging.get().is_some()>
            <div
                class="ob-resize-backdrop"
                aria-hidden="true"
                on:pointerup=move |_| {
                    if control
                        .active_drag
                        .try_get_untracked()
                        .flatten()
                        .is_some_and(|drag| drag.moved)
                    {
                        persist_stored_widths(control.stored.get_untracked());
                    }
                    control.cancel_drag();
                }
            />
        </Show>
    }
    .into_any()
}

#[cfg(target_arch = "wasm32")]
fn current_viewport_width() -> f64 {
    web_sys::window()
        .and_then(|window| window.inner_width().ok())
        .and_then(|value| value.as_f64())
        .unwrap_or(1280.0)
}

#[cfg(not(target_arch = "wasm32"))]
fn current_viewport_width() -> f64 {
    1280.0
}

#[cfg(target_arch = "wasm32")]
fn apply_css_vars(eff: EffectiveLayoutWidths) {
    if let Some(root) = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|doc| doc.document_element())
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let style = root.style();
        let _ = style.set_property("--ob-sidebar-w", &format!("{:.1}px", eff.sidebar_w));
        let _ = style.set_property("--ob-third-pane-w", &format!("{:.1}px", eff.third_pane_w));
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn apply_css_vars(_eff: EffectiveLayoutWidths) {}

#[cfg(target_arch = "wasm32")]
fn read_storage_raw() -> Option<String> {
    web_sys::window()
        .and_then(|window| window.local_storage().ok().flatten())
        .and_then(|storage| storage.get_item(LAYOUT_WIDTHS_STORAGE_KEY).ok().flatten())
}

#[cfg(not(target_arch = "wasm32"))]
fn read_storage_raw() -> Option<String> {
    None
}

#[cfg(target_arch = "wasm32")]
fn persist_stored_widths(widths: StoredLayoutWidths) {
    if let Some(storage) =
        web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    {
        if widths.sidebar_w.is_none() && widths.third_pane_w.is_none() {
            let _ = storage.remove_item(LAYOUT_WIDTHS_STORAGE_KEY);
        } else if let Some(encoded) = encode_stored_widths(widths) {
            let _ = storage.set_item(LAYOUT_WIDTHS_STORAGE_KEY, &encoded);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn persist_stored_widths(_widths: StoredLayoutWidths) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_codec_is_closed_and_recovers_from_invalid_values() {
        assert_eq!(LAYOUT_WIDTHS_STORAGE_KEY, "wrokbot.layout.widths.v1");
        let encoded = encode_stored_widths(StoredLayoutWidths {
            sidebar_w: Some(300.0),
            third_pane_w: Some(460.0),
        })
        .expect("encode");
        assert_eq!(
            parse_stored_widths(&encoded),
            StoredLayoutWidths {
                sidebar_w: Some(300.0),
                third_pane_w: Some(460.0),
            }
        );
        assert_eq!(
            parse_stored_widths(r#"{"sidebarW":-10,"thirdPaneW":0}"#),
            StoredLayoutWidths::default()
        );
        assert_eq!(
            parse_stored_widths(r#"{"sidebarW":300,"unknown":true}"#),
            StoredLayoutWidths::default()
        );
        assert_eq!(
            parse_stored_widths("not-json"),
            StoredLayoutWidths::default()
        );
    }

    #[test]
    fn medium_and_minimum_desktop_widths_keep_sidebar_resizable_and_center_safe() {
        // 960px minimum window: Zone 4 is Sheet, Zone 2 resizable [200, 420], center >= 484px.
        let min960 = compute_effective_widths(960.0, true, false, false, Some(420.0), None);
        assert!(min960.show_sidebar_handle);
        assert!(!min960.show_third_handle);
        assert_eq!(min960.sidebar_w, 420.0);
        assert_eq!(min960.sidebar_max, 420.0);
        assert!(960.0 - RAIL_W - OUTER_BEZEL_W - min960.sidebar_w >= 484.0);

        // 701px reset-left: default 248px must clamp down to 225px so center stays >= 420px.
        let reset701 = compute_effective_widths(701.0, true, false, false, None, None);
        assert!(reset701.show_sidebar_handle);
        assert!(!reset701.show_third_handle);
        assert_eq!(reset701.sidebar_w, 225.0);
        assert!((701.0 - RAIL_W - OUTER_BEZEL_W - reset701.sidebar_w - CENTER_FLOOR).abs() < 0.01);

        // <= 700px hides both handles.
        let mobile = compute_effective_widths(700.0, true, true, false, Some(300.0), Some(400.0));
        assert!(!mobile.show_sidebar_handle);
        assert!(!mobile.show_third_handle);
    }

    #[test]
    fn wide_reset_right_clamps_against_sidebar_to_preserve_420px_center_floor() {
        // 1280px with left=420px, right reset to None (default 435.2px):
        // budget = 1280 - 52 - 4 - 8 - 420 = 796px -> right clamps to 376px, center == 420px.
        let reset_right = compute_effective_widths(1280.0, true, true, false, Some(420.0), None);
        assert!(reset_right.show_sidebar_handle);
        assert!(reset_right.show_third_handle);
        assert_eq!(reset_right.sidebar_w, 420.0);
        assert!((reset_right.third_pane_w - 376.0).abs() < 0.01);
        let center = 1280.0
            - RAIL_W
            - OUTER_BEZEL_W
            - RIGHT_SEAM_W
            - reset_right.sidebar_w
            - reset_right.third_pane_w;
        assert!((center - CENTER_FLOOR).abs() < 0.01);

        // 1440px expanded_wide uses 45vw default (648px) and keeps center >= 420px.
        let expanded = compute_effective_widths(1440.0, true, true, true, None, None);
        assert!((expanded.third_pane_w - 648.0).abs() < 0.01);
        let expanded_center = 1440.0
            - RAIL_W
            - OUTER_BEZEL_W
            - RIGHT_SEAM_W
            - expanded.sidebar_w
            - expanded.third_pane_w;
        assert!(expanded_center >= CENTER_FLOOR);
    }

    #[test]
    fn drag_direction_moves_sidebar_right_and_third_pane_left() {
        let eff = compute_effective_widths(1440.0, true, true, false, None, None);
        let sb = compute_drag_width(ResizeSide::Sidebar, 300.0, 248.0, 350.0, eff);
        assert_eq!(sb, 298.0);
        let tp = compute_drag_width(ResizeSide::ThirdPane, 900.0, 489.6, 850.0, eff);
        assert!((tp - 539.6).abs() < 0.01);

        // Micro-jitter stays below DRAG_THRESHOLD_PX so click/dblclick stay unobstructed.
        assert!(!crosses_drag_threshold(300.0, 300.0));
        assert!(!crosses_drag_threshold(300.0, 302.5));
        assert!(crosses_drag_threshold(300.0, 303.0));
        assert!(crosses_drag_threshold(300.0, 297.0));

        // Using frozen start_eff prevents a one-way ratchet when dragging left then back right
        // under a budget-clamped Zone 4 width (1280px, sidebar=420, third=None -> 376).
        let start_eff = compute_effective_widths(1280.0, true, true, false, Some(420.0), None);
        let left = compute_drag_width(ResizeSide::Sidebar, 472.0, 420.0, 432.0, start_eff);
        assert_eq!(left, 380.0);
        let back_right = compute_drag_width(ResizeSide::Sidebar, 472.0, 420.0, 472.0, start_eff);
        assert_eq!(back_right, 420.0);
    }
}
