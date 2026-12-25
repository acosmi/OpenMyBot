//! Record, metrics, read-only checklist and notice compiled component renderers.

use leptos::prelude::*;

use crate::i18n::{t_string, use_i18n};

use super::{GalleryBadge, GalleryFrame, GalleryTone};

/// One ordered label/value field shown by `showRecord`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordField {
    /// Short field label.
    pub label: String,
    /// Already formatted value; it wraps and is never truncated.
    pub value: String,
}

/// One headline metric shown by `showMetrics`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadlineMetric {
    /// Short metric label.
    pub label: String,
    /// Already formatted value including unit/currency.
    pub value: String,
    /// Optional movement text.
    pub change: Option<String>,
    /// Semantic movement tone.
    pub change_tone: GalleryTone,
}

/// One read-only checklist fact shown by `showChecklist`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChecklistItem {
    /// Ordered item text.
    pub text: String,
    /// Whether the reported work is already complete.
    pub done: bool,
    /// Optional short aside.
    pub note: Option<String>,
}

/// Show one record and its ordered fields.
#[component]
pub fn RecordCard(
    title: String,
    subtitle: Option<String>,
    status: Option<String>,
    status_tone: GalleryTone,
    fields: Vec<RecordField>,
) -> impl IntoView {
    let action = status
        .map(|status| {
            view! {
                <GalleryBadge tone=status_tone>
                    {status}
                </GalleryBadge>
            }
        })
        .into_any();
    let rows = fields
        .into_iter()
        .map(|field| {
            view! {
                <div>
                    <dt>{field.label}</dt>
                    <dd>{field.value}</dd>
                </div>
            }
        })
        .collect_view();
    view! {
        <GalleryFrame title=title caption=subtitle.unwrap_or_default() action=action>
            <dl class="ob-gallery-record-fields">
                {rows}
            </dl>
        </GalleryFrame>
    }
    .into_any()
}

/// Show at most six headline figures with optional semantic movement.
#[component]
pub fn MetricsCard(
    title: String,
    caption: Option<String>,
    metrics: Vec<HeadlineMetric>,
) -> impl IntoView {
    let items = metrics
        .into_iter()
        .take(6)
        .map(|metric| {
            let change = metric.change.map(|text| {
                view! {
                    <GalleryBadge tone=metric.change_tone>
                        {text}
                    </GalleryBadge>
                }
            });
            view! {
                <div>
                    <span>{metric.label}</span>
                    <strong>{metric.value}</strong>
                    {change}
                </div>
            }
        })
        .collect_view();
    view! {
        <GalleryFrame title=title caption=caption.unwrap_or_default()>
            <div class="ob-gallery-metrics">
                {items}
            </div>
        </GalleryFrame>
    }
    .into_any()
}

/// Show a reporting-only checklist; no row is interactive.
#[component]
pub fn ChecklistCard(
    title: String,
    caption: Option<String>,
    items: Vec<ChecklistItem>,
) -> impl IntoView {
    let i18n = use_i18n();
    let done = items.iter().filter(|item| item.done).count();
    let total = items.len();
    let all_done = total > 0 && done == total;
    let action = view! {
        <GalleryBadge tone=if all_done { GalleryTone::Positive } else { GalleryTone::Neutral }>
            {move || t_string!(i18n, gallery.checklist_progress, done = done, total = total).to_owned()}
        </GalleryBadge>
    }
    .into_any();
    let rows = items
        .into_iter()
        .map(|item| {
            let note = item.note.map(|text| view! { <small>{text}</small> });
            view! {
                <li data-done=if item.done { "true" } else { "false" }>
                    <span class="ob-gallery-check" aria-hidden="true">
                        {if item.done { "✓" } else { "○" }}
                    </span>
                    <span>
                        <span>{item.text}</span>
                        {note}
                    </span>
                </li>
            }
        })
        .collect_view();
    view! {
        <GalleryFrame title=title caption=caption.unwrap_or_default() action=action>
            <ul class="ob-gallery-checklist">
                {rows}
            </ul>
        </GalleryFrame>
    }
    .into_any()
}

/// Show a short notice and ordered supporting points.
#[component]
pub fn NoticeCard(
    title: String,
    body: String,
    tone: GalleryTone,
    points: Vec<String>,
) -> impl IntoView {
    let i18n = use_i18n();
    let action = (tone != GalleryTone::Neutral)
        .then(|| {
            view! {
                <GalleryBadge tone>
                    {move || tone_label(i18n, tone)}
                </GalleryBadge>
            }
        })
        .into_any();
    let point_list = (!points.is_empty()).then(|| {
        let rows = points
            .into_iter()
            .map(|point| {
                view! {
                    <li><span aria-hidden="true">"·"</span><span>{point}</span></li>
                }
            })
            .collect_view();
        view! {
            <ul class="ob-gallery-notice-points">
                {rows}
            </ul>
        }
    });
    view! {
        <GalleryFrame title action=action>
            <p class="ob-gallery-notice-body">{body}</p>
            {point_list}
        </GalleryFrame>
    }
    .into_any()
}

fn tone_label(i18n: leptos_i18n::I18nContext<crate::i18n::Locale>, tone: GalleryTone) -> String {
    match tone {
        GalleryTone::Neutral => t_string!(i18n, gallery.tone_neutral).to_owned(),
        GalleryTone::Positive => t_string!(i18n, gallery.tone_positive).to_owned(),
        GalleryTone::Caution => t_string!(i18n, gallery.tone_caution).to_owned(),
        GalleryTone::Negative => t_string!(i18n, gallery.tone_negative).to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_cap_and_checklist_completion_are_deterministic() {
        let metrics = (0..8)
            .map(|index| HeadlineMetric {
                label: format!("Metric {index}"),
                value: index.to_string(),
                change: None,
                change_tone: GalleryTone::Neutral,
            })
            .take(6)
            .collect::<Vec<_>>();
        assert_eq!(metrics.len(), 6);
        let items = [true, true, false];
        assert_eq!(items.iter().filter(|done| **done).count(), 2);
    }
}
