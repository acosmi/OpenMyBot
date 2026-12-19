//! Empty-state primitive.

use leptos::prelude::*;

use crate::icons::Icon;

use super::{IconSize, IconView};

/// Render a titled empty state without inventing a disabled action.
#[component]
pub fn EmptyState(
    /// Caller-owned stable heading id; required so multiple empty states cannot share a hidden
    /// primitive-global id.
    heading_id: &'static str,
    /// Empty-state heading.
    #[prop(into)]
    title: TextProp,
    /// Explanatory body.
    #[prop(into)]
    body: TextProp,
    /// Optional understated semantic icon anchor above the heading.
    #[prop(optional)]
    icon: Option<Icon>,
) -> impl IntoView {
    view! {
        <section class="ob-empty-state" aria-labelledby=heading_id>
            {icon.map(|icon| view! {
                <span class="text-fg-muted" aria-hidden="true">
                    <IconView icon size=IconSize::Navigation />
                </span>
            })}
            <h2 id=heading_id class="ob-empty-title">{move || title.get()}</h2>
            <p class="ob-empty-body">{move || body.get()}</p>
        </section>
    }
    .into_any()
}
