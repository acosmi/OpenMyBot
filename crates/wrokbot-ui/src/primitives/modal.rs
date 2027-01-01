//! Shared modal kernel for Dialog and Sheet.

use std::cell::RefCell;

use leptos::context::Provider;
use leptos::ev::KeyboardEvent;
use leptos::html;
use leptos::prelude::*;

use crate::i18n::{t_string, use_i18n};

/// Sheet edge; all four upstream placements remain available.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SheetSide {
    /// Inline end; default in LTR layouts.
    #[default]
    Right,
    /// Inline start.
    Left,
    /// Block start.
    Top,
    /// Block end.
    Bottom,
}

impl SheetSide {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Right => "right",
            Self::Left => "left",
            Self::Top => "top",
            Self::Bottom => "bottom",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ModalPresentation {
    Dialog,
    Sheet(SheetSide),
}

impl ModalPresentation {
    const fn kind(self) -> &'static str {
        match self {
            Self::Dialog => "dialog",
            Self::Sheet(_) => "sheet",
        }
    }

    const fn side(self) -> Option<&'static str> {
        match self {
            Self::Dialog => None,
            Self::Sheet(side) => Some(side.as_str()),
        }
    }
}

#[derive(Clone)]
struct ModalContext {
    id: String,
    open: RwSignal<bool>,
    stacked: RwSignal<bool>,
    trigger_ref: NodeRef<html::Button>,
    panel_ref: NodeRef<html::Div>,
    presentation: ModalPresentation,
    on_close: Option<UnsyncCallback<()>>,
    inline: Signal<bool>,
    composing: StoredValue<bool>,
}

pub(crate) fn modal_root(
    open: RwSignal<bool>,
    presentation: ModalPresentation,
    on_close: Option<UnsyncCallback<()>>,
    id: String,
    children: Children,
) -> impl IntoView {
    modal_root_with_inline(
        open,
        presentation,
        on_close,
        id,
        Signal::derive(|| false),
        children,
    )
}

// A responsive navigation owns one mounted tree while changing between inline and modal layout.
pub(crate) fn modal_root_with_inline(
    open: RwSignal<bool>,
    presentation: ModalPresentation,
    on_close: Option<UnsyncCallback<()>>,
    id: String,
    inline: Signal<bool>,
    children: Children,
) -> impl IntoView {
    assert_dom_id(&id);
    let context = ModalContext {
        id,
        open,
        stacked: RwSignal::new(false),
        trigger_ref: NodeRef::new(),
        panel_ref: NodeRef::new(),
        presentation,
        on_close,
        inline,
        composing: StoredValue::new(false),
    };
    install_modal_lifecycle(context.clone());
    install_outside_focus_keys(context.clone());
    view! { <Provider value=context>{children()}</Provider> }.into_any()
}

pub(crate) fn modal_trigger(
    id: Option<String>,
    disabled: MaybeProp<bool>,
    children: Children,
) -> impl IntoView {
    if let Some(id) = &id {
        assert_dom_id(id);
    }
    let context = modal_context();
    let controls = format!("{}-panel", context.id);
    let open = context.open;
    let trigger_ref = context.trigger_ref;
    let click_context = context;
    view! {
        <button
            id=id
            type="button"
            class="ob-modal-trigger"
            node_ref=trigger_ref
            aria-haspopup="dialog"
            aria-expanded=move || if open.get() { "true" } else { "false" }
            aria-controls=controls
            disabled=move || disabled.get().unwrap_or(false)
            on:click=move |_| {
                if !disabled.get().unwrap_or(false) {
                    click_context.open.set(true);
                }
            }
            on:keydown=move |event: KeyboardEvent| {
                if event.repeat() && matches!(event.key().as_str(), "Enter" | " ") {
                    event.prevent_default();
                }
            }
        >
            {children()}
        </button>
    }
    .into_any()
}

pub(crate) fn modal_content(
    title: TextProp,
    description: TextProp,
    show_close_button: bool,
    children: Children,
) -> impl IntoView {
    let context = modal_context();
    let panel_id = format!("{}-panel", context.id);
    let title_id = format!("{}-title", context.id);
    let description_id = format!("{}-description", context.id);
    let title_aria_id = title_id.clone();
    let description_aria_id = description_id.clone();
    let close_id = format!("{}-close", context.id);
    let open = context.open;
    let stacked = context.stacked;
    let inline = context.inline;
    let panel_ref = context.panel_ref;
    let presentation = context.presentation;
    let composing = context.composing;
    let layer_close = context.clone();
    let key_context = context.clone();
    let description_visible = description.clone();
    let description_hidden = description.clone();
    let description_text = description;
    view! {
        <div
                class="ob-modal-layer"
                hidden=move || !inline.get() && !open.get()
                data-inline=move || inline.get().then_some("true")
                data-stacked=move || stacked.get().then_some("true")
                data-presentation=presentation.kind()
                data-side=presentation.side()
            >
                <div
                    class="ob-modal-backdrop"
                    hidden=move || inline.get()
                    on:click=move |_| close(layer_close.clone())
                ></div>
                <div
                    id=panel_id
                    class="ob-modal-panel"
                    role=move || (!inline.get()).then_some("dialog")
                    aria-modal=move || (!inline.get()).then_some("true")
                    aria-labelledby=move || (!inline.get()).then(|| title_aria_id.clone())
                    aria-describedby=move || {
                        (!inline.get() && !description_visible.get().is_empty()).then(|| description_aria_id.clone())
                    }
                    tabindex=move || (!inline.get()).then_some("-1")
                    node_ref=panel_ref
                    data-presentation=presentation.kind()
                    data-side=presentation.side()
                    on:compositionstart=move |_| composing.set_value(true)
                    on:compositionend=move |_| composing.set_value(false)
                    on:keydown=move |event| {
                        if !inline.get() { handle_panel_key(event, key_context.clone()); }
                    }
                >
                    <header class="ob-modal-header" hidden=move || inline.get()>
                        <h2 id=title_id>{move || title.get()}</h2>
                        <p
                            id=description_id
                            hidden=move || description_hidden.get().is_empty()
                        >
                            {move || description_text.get()}
                        </p>
                    </header>
                    {show_close_button.then(|| view! {
                        <ModalCloseButton id=close_id />
                    })}
                    {children()}
                </div>
        </div>
    }
    .into_any()
}

#[component]
fn ModalCloseButton(id: String) -> impl IntoView {
    let i18n = use_i18n();
    let context = modal_context();
    let inline = context.inline;
    view! {
        <button
            id=id
            type="button"
            class="ob-modal-close"
            hidden=move || inline.get()
            aria-label=move || t_string!(i18n, common.close).to_owned()
            on:click=move |_| close(context.clone())
        >
            "×"
        </button>
    }
    .into_any()
}

pub(crate) fn modal_close(id: Option<String>, children: Children) -> impl IntoView {
    if let Some(id) = &id {
        assert_dom_id(id);
    }
    let context = modal_context();
    let click_context = context;
    view! {
        <button
            id=id
            type="button"
            class="ob-button"
            data-variant="chip"
            data-size="md"
            on:click=move |_| close(click_context.clone())
            on:keydown=move |event: KeyboardEvent| {
                if event.repeat() && matches!(event.key().as_str(), "Enter" | " ") {
                    event.prevent_default();
                }
            }
        >{children()}</button>
    }
    .into_any()
}

pub(crate) fn modal_body(children: Children) -> impl IntoView {
    view! { <div class="ob-modal-body">{children()}</div> }.into_any()
}

pub(crate) fn modal_footer(children: Children) -> impl IntoView {
    view! { <footer class="ob-modal-footer">{children()}</footer> }.into_any()
}

fn modal_context() -> ModalContext {
    use_context::<ModalContext>().expect("modal compound component must be nested in Dialog/Sheet")
}

fn install_modal_lifecycle(context: ModalContext) {
    let was_open = StoredValue::new(false);
    #[cfg(target_arch = "wasm32")]
    let previous_focus = StoredValue::new_local(None::<web_sys::HtmlElement>);
    let effect_context = context.clone();
    Effect::new(move |_| {
        let open = effect_context.open.get() && !effect_context.inline.get();
        let previous = was_open.get_value();
        if open == previous {
            return;
        }
        was_open.set_value(open);
        effect_context.composing.set_value(false);
        if open {
            #[cfg(target_arch = "wasm32")]
            {
                use wasm_bindgen::JsCast as _;
                previous_focus.set_value(
                    web_sys::window()
                        .and_then(|window| window.document())
                        .and_then(|document| document.active_element())
                        .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok()),
                );
            }
            let stacked_above_existing = push_open_modal(&effect_context.id);
            effect_context.stacked.set(stacked_above_existing);
            let focus_context = effect_context.clone();
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                leptos::task::tick().await;
                if is_top_open_modal(&focus_context.id) {
                    focus_first_or_panel(focus_context.panel_ref);
                }
            });
        } else {
            effect_context.stacked.set(false);
            remove_open_modal(&effect_context.id);
            let trigger_ref = effect_context.trigger_ref;
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                leptos::task::tick().await;
                #[cfg(target_arch = "wasm32")]
                if let Some(previous) = previous_focus.get_value()
                    && visible_focus_target(&previous)
                {
                    _ = previous.focus();
                } else {
                    focus_trigger(trigger_ref);
                }
                #[cfg(not(target_arch = "wasm32"))]
                focus_trigger(trigger_ref);
            });
        }
    });
    on_cleanup(move || {
        remove_open_modal(&context.id);
        #[cfg(target_arch = "wasm32")]
        if was_open.get_value()
            && let Some(previous) = previous_focus.get_value()
            && visible_focus_target(&previous)
        {
            _ = previous.focus();
        }
    });
}

fn close(context: ModalContext) {
    if context.open.get_untracked() {
        context.composing.set_value(false);
        context.open.set(false);
        if let Some(callback) = context.on_close {
            callback.run(());
        }
    }
}

// A focused submit button may become disabled and send focus to body. Keep modal keyboard
// handling reachable in that case without handling keys twice inside the visible panel.
fn install_outside_focus_keys(context: ModalContext) {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::{JsCast, closure::Closure};

        let Some(document) = web_sys::window().and_then(|window| window.document()) else {
            return;
        };
        let key_document = document.clone();
        let callback = Closure::<dyn FnMut(KeyboardEvent)>::new(move |event: KeyboardEvent| {
            if event.default_prevented()
                || event.is_composing()
                || context.composing.try_get_value() == Some(true)
                || !matches!(event.key().as_str(), "Escape" | "Tab")
                || context.open.try_get_untracked() != Some(true)
                || context.inline.try_get_untracked() != Some(false)
                || !is_top_open_modal(&context.id)
            {
                return;
            }
            let Some(panel) = context.panel_ref.get() else {
                return;
            };
            if !visible_focus_target(&panel)
                || key_document
                    .active_element()
                    .is_some_and(|active| web_sys::Node::contains(&panel, Some(active.as_ref())))
            {
                return;
            }
            event.prevent_default();
            if event.key() == "Escape" {
                close(context.clone());
            } else if event.shift_key()
                && let Some(last) = focusables(context.panel_ref).last()
            {
                _ = last.focus();
            } else {
                focus_first_or_panel(context.panel_ref);
            }
        });
        if document
            .add_event_listener_with_callback("keydown", callback.as_ref().unchecked_ref())
            .is_err()
        {
            return;
        }
        let listener = StoredValue::new_local(Some((document, callback)));
        on_cleanup(move || {
            listener.update_value(|listener| {
                if let Some((document, callback)) = listener.take() {
                    _ = document.remove_event_listener_with_callback(
                        "keydown",
                        callback.as_ref().unchecked_ref(),
                    );
                }
            });
        });
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = context;
}

fn handle_panel_key(event: KeyboardEvent, context: ModalContext) {
    if event.default_prevented()
        || event.is_composing()
        || context.composing.get_value()
        || !is_top_open_modal(&context.id)
    {
        return;
    }
    match event.key().as_str() {
        "Escape" => {
            event.prevent_default();
            close(context);
        }
        "Tab" => trap_tab(event, context.panel_ref),
        _ => {}
    }
}

fn assert_dom_id(id: &str) {
    assert!(
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "modal id must be one bounded DOM token"
    );
}

#[cfg(target_arch = "wasm32")]
fn focusables(panel_ref: NodeRef<html::Div>) -> Vec<web_sys::HtmlElement> {
    use wasm_bindgen::JsCast;

    let Some(panel) = panel_ref.get() else {
        return Vec::new();
    };
    let selector = "a[href],button:not([disabled]),input:not([disabled]),textarea:not([disabled]),select:not([disabled]),summary,[tabindex]:not([tabindex='-1'])";
    let Ok(nodes) = web_sys::Element::query_selector_all(&panel, selector) else {
        return Vec::new();
    };
    (0..nodes.length())
        .filter_map(|index| nodes.item(index))
        .filter_map(|node| node.dyn_into::<web_sys::HtmlElement>().ok())
        .filter(|element| element.tab_index() >= 0 && visible_focus_target(element))
        .collect()
}

#[cfg(target_arch = "wasm32")]
fn visible_focus_target(element: &web_sys::HtmlElement) -> bool {
    let rect = element.get_bounding_client_rect();
    if !element.is_connected()
        || rect.width() <= 0.0
        || rect.height() <= 0.0
        || element.closest("[hidden],[inert]").ok().flatten().is_some()
    {
        return false;
    }
    // Chromium can retain layout rectangles for closed-details descendants. Only the
    // direct summary remains focusable; geometry alone cannot prove visibility here.
    let mut ancestor = element.parent_element();
    while let Some(parent) = ancestor {
        if parent.tag_name() == "DETAILS" && !parent.has_attribute("open") {
            let in_summary = parent
                .query_selector(":scope > summary")
                .ok()
                .flatten()
                .is_some_and(|summary| summary.contains(Some(element.as_ref())));
            if !in_summary {
                return false;
            }
        }
        ancestor = parent.parent_element();
    }
    web_sys::window()
        .and_then(|window| window.get_computed_style(element).ok().flatten())
        .is_some_and(|style| {
            !matches!(
                style.get_property_value("visibility").ok().as_deref(),
                Some("hidden" | "collapse")
            )
        })
}

#[cfg(target_arch = "wasm32")]
fn focus_first_or_panel(panel_ref: NodeRef<html::Div>) {
    if let Some(first) = focusables(panel_ref).first() {
        _ = first.focus();
    } else if let Some(panel) = panel_ref.get() {
        _ = web_sys::HtmlElement::focus(&panel);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn focus_first_or_panel(_panel_ref: NodeRef<html::Div>) {}

#[cfg(target_arch = "wasm32")]
fn focus_trigger(trigger_ref: NodeRef<html::Button>) {
    if let Some(trigger) = trigger_ref.get() {
        _ = web_sys::HtmlElement::focus(&trigger);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn focus_trigger(_trigger_ref: NodeRef<html::Button>) {}

fn trap_tab(event: KeyboardEvent, panel_ref: NodeRef<html::Div>) {
    #[cfg(target_arch = "wasm32")]
    {
        let focusables = focusables(panel_ref);
        let Some(first) = focusables.first() else {
            event.prevent_default();
            focus_first_or_panel(panel_ref);
            return;
        };
        let last = focusables.last().expect("first implies last");
        let active = web_sys::window()
            .and_then(|window| window.document())
            .and_then(|document| document.active_element());
        let is_first = active
            .as_ref()
            .is_some_and(|active| js_sys::Object::is(active.as_ref(), first.as_ref()));
        let is_last = active
            .as_ref()
            .is_some_and(|active| js_sys::Object::is(active.as_ref(), last.as_ref()));
        if event.shift_key() && is_first {
            event.prevent_default();
            _ = last.focus();
        } else if !event.shift_key() && is_last {
            event.prevent_default();
            _ = first.focus();
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, panel_ref);
}

#[derive(Default)]
struct ModalStack {
    open: Vec<String>,
    #[cfg(target_arch = "wasm32")]
    saved_body_overflow: Option<String>,
}

impl ModalStack {
    fn open_modal(&mut self, modal_id: &str) {
        self.open.retain(|id| id != modal_id);
        self.open.push(modal_id.to_owned());
    }

    fn close_modal(&mut self, modal_id: &str) -> bool {
        let before = self.open.len();
        self.open.retain(|id| id != modal_id);
        self.open.len() != before
    }

    fn top(&self) -> Option<&str> {
        self.open.last().map(String::as_str)
    }

    #[cfg(any(target_arch = "wasm32", test))]
    fn is_empty(&self) -> bool {
        self.open.is_empty()
    }
}

thread_local! {
    static OPEN_MODALS: RefCell<ModalStack> = RefCell::new(ModalStack::default());
}

pub(crate) fn push_open_modal(modal_id: &str) -> bool {
    OPEN_MODALS.with(|stack| {
        let mut stack = stack.borrow_mut();
        let stacked = stack.open.iter().any(|existing| existing != modal_id);
        stack.open_modal(modal_id);
        sync_modal_dom(&mut stack);
        stacked
    })
}

pub(crate) fn remove_open_modal(modal_id: &str) {
    OPEN_MODALS.with(|stack| {
        let mut stack = stack.borrow_mut();
        if stack.close_modal(modal_id) {
            sync_modal_dom(&mut stack);
        }
    });
}

pub(crate) fn is_top_open_modal(modal_id: &str) -> bool {
    OPEN_MODALS.with(|stack| stack.borrow().top() == Some(modal_id))
}

fn sync_modal_dom(stack: &mut ModalStack) {
    sync_body_lock(stack);
    sync_background_inert(stack);
}

fn sync_body_lock(stack: &mut ModalStack) {
    #[cfg(target_arch = "wasm32")]
    if let Some(body) = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.body())
    {
        let style = web_sys::HtmlElement::style(&body);
        if stack.is_empty() {
            if let Some(value) = stack.saved_body_overflow.take() {
                if value.is_empty() {
                    _ = style.remove_property("overflow");
                } else {
                    _ = style.set_property("overflow", &value);
                }
            }
        } else {
            if stack.saved_body_overflow.is_none() {
                stack.saved_body_overflow =
                    Some(style.get_property_value("overflow").unwrap_or_default());
            }
            _ = style.set_property("overflow", "hidden");
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = stack;
}

fn sync_background_inert(stack: &ModalStack) {
    #[cfg(target_arch = "wasm32")]
    if let Some(document) = web_sys::window().and_then(|window| window.document()) {
        if let Ok(nodes) = document.query_selector_all("[data-openmybot-modal-inert]") {
            for index in 0..nodes.length() {
                if let Some(node) = nodes.item(index) {
                    use wasm_bindgen::JsCast;
                    if let Ok(element) = node.dyn_into::<web_sys::Element>() {
                        _ = element.remove_attribute("inert");
                        _ = element.remove_attribute("aria-hidden");
                        _ = element.remove_attribute("data-openmybot-modal-inert");
                    }
                }
            }
        }
        let Some(top_id) = stack.top() else {
            return;
        };
        let Some(mut current) = document
            .get_element_by_id(&format!("{top_id}-panel"))
            .and_then(|panel| panel.parent_element())
        else {
            return;
        };
        while let Some(parent) = current.parent_element() {
            if current.tag_name() == "BODY" {
                break;
            }
            let children = parent.children();
            for index in 0..children.length() {
                if let Some(child) = children.item(index)
                    && !js_sys::Object::is(child.as_ref(), current.as_ref())
                {
                    _ = child.set_attribute("inert", "");
                    _ = child.set_attribute("aria-hidden", "true");
                    _ = child.set_attribute("data-openmybot-modal-inert", "true");
                }
            }
            current = parent;
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = stack;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sheet_sides_and_modal_ids_are_closed() {
        assert_eq!(SheetSide::Right.as_str(), "right");
        assert_eq!(SheetSide::Left.as_str(), "left");
        assert_eq!(SheetSide::Top.as_str(), "top");
        assert_eq!(SheetSide::Bottom.as_str(), "bottom");
        assert_dom_id("credential-dialog");
    }

    #[test]
    #[should_panic(expected = "modal id")]
    fn modal_id_cannot_split_aria_tokens() {
        assert_dom_id("bad dialog");
    }

    #[test]
    fn stacked_modals_track_top_and_restore_previous_modal() {
        let mut stack = ModalStack::default();
        assert!(stack.is_empty());
        assert_eq!(stack.top(), None);

        stack.open_modal("new-bot-dialog");
        assert_eq!(stack.top(), Some("new-bot-dialog"));
        assert!(!stack.is_empty());

        stack.open_modal("local-confirmation-dialog");
        assert_eq!(stack.top(), Some("local-confirmation-dialog"));
        assert!(!stack.is_empty());

        assert!(stack.close_modal("local-confirmation-dialog"));
        assert_eq!(stack.top(), Some("new-bot-dialog"));
        assert!(!stack.is_empty());

        assert!(stack.close_modal("new-bot-dialog"));
        assert_eq!(stack.top(), None);
        assert!(stack.is_empty());

        assert!(!stack.close_modal("new-bot-dialog"));
    }

    #[test]
    fn reopening_modal_promotes_it_to_top_without_duplicates() {
        let mut stack = ModalStack::default();
        stack.open_modal("credential-dialog");
        stack.open_modal("local-confirmation-dialog");
        stack.open_modal("credential-dialog");
        assert_eq!(stack.top(), Some("credential-dialog"));

        assert!(stack.close_modal("credential-dialog"));
        assert_eq!(stack.top(), Some("local-confirmation-dialog"));
        assert!(stack.close_modal("local-confirmation-dialog"));
        assert!(stack.is_empty());
    }

    #[test]
    fn closing_underlying_modal_keeps_top_modal_active() {
        let mut stack = ModalStack::default();
        stack.open_modal("credential-dialog");
        stack.open_modal("local-confirmation-dialog");

        assert!(stack.close_modal("credential-dialog"));
        assert_eq!(stack.top(), Some("local-confirmation-dialog"));
        assert!(!stack.is_empty());

        assert!(stack.close_modal("local-confirmation-dialog"));
        assert_eq!(stack.top(), None);
        assert!(stack.is_empty());
    }
}
