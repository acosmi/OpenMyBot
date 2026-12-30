//! The composer's control row shared by the four send entries (UI spec v5.2 §7.2, §7.3): small
//! buttons for the assistant, the model and the skills, each opening the one popup surface, and the
//! send/stop actions. Status never renders in this row; it goes to the `StatusSlot` above the
//! composer. Only DOM and feedback live here: what is sent stays with each entry.

use leptos::prelude::*;

use super::models::{ModelComposer, ModelPicker};
use super::skills::{SkillComposer, SkillPicker};
use super::status::SlotNotice;
use crate::features::bot_threads::model::{ModelComposerV2, ModelPickerV2};
use crate::i18n::{Locale, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{Button, ButtonSize, ButtonVariant, IconSize, IconView, NoticeTone};

/// Which model choice the entry submits with.
#[derive(Clone, Copy)]
pub(crate) enum ComposerModel {
    /// Channel entries using only the v1 run model selection (design gallery only).
    #[cfg(feature = "design-gallery")]
    Run(ModelComposer),
    /// Entries that switch dynamically from v1 to multi-source v2 when `use_v2` is true.
    Channel {
        v1: ModelComposer,
        v2: ModelComposerV2,
        use_v2: Signal<bool>,
    },
}

/// One composer action button.
#[derive(Clone, Copy)]
pub(crate) struct ComposerAction {
    pub(crate) disabled: Signal<bool>,
    pub(crate) loading: Signal<bool>,
    /// Accessible name; the send and stop buttons show only an icon.
    pub(crate) label: Signal<String>,
    pub(crate) run: UnsyncCallback<()>,
}

/// Notices the model and skill choices add to the entry's status slot, in this order.
pub(crate) fn choice_notices(
    i18n: leptos_i18n::I18nContext<Locale>,
    model: ComposerModel,
    skills: SkillComposer,
    locked: bool,
) -> Vec<SlotNotice> {
    let mut notices = match model {
        #[cfg(feature = "design-gallery")]
        ComposerModel::Run(model) => model.status_notices(i18n, locked),
        ComposerModel::Channel { v1, v2, use_v2 } => {
            if use_v2.get() {
                v2.status_notices(i18n, locked)
            } else {
                v1.status_notices(i18n, locked)
            }
        }
    };
    if skills.invalid.get() {
        notices.push(SlotNotice::new(
            NoticeTone::Error,
            t_string!(i18n, skills.selection_invalid),
        ));
    }
    notices
}

/// The control row. Children, when given, are the assistant control.
#[component]
pub(crate) fn ComposerControls(
    model: ComposerModel,
    skills: SkillComposer,
    /// The entry's inputs are locked.
    disabled: Signal<bool>,
    send: ComposerAction,
    /// Replaces the send button while `visible` (channel run stop).
    #[prop(optional)]
    stop: Option<(Signal<bool>, ComposerAction)>,
    /// The direct assistant's "stop and take over", shown while `visible`.
    #[prop(optional)]
    take_over: Option<(Signal<bool>, ComposerAction)>,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    let i18n = use_i18n();
    let send_button = move || {
        view! {
            <Button
                variant=ButtonVariant::Primary
                size=ButtonSize::Medium
                disabled=send.disabled
                loading=send.loading
                on_activate=send.run
            >
                <IconView icon=Icon::ArrowUp size=IconSize::Navigation />
                <span class="ob-visually-hidden">{move || send.label.get()}</span>
            </Button>
        }
    };
    let action = match stop {
        Some((visible, stop)) => view! {
            <Show when=move || visible.get() fallback=send_button>
                <Button
                    variant=ButtonVariant::Ghost
                    size=ButtonSize::Medium
                    disabled=stop.disabled
                    loading=stop.loading
                    on_activate=stop.run
                >
                    <IconView icon=Icon::CircleStop size=IconSize::Inline />
                    <span class="ob-visually-hidden">{move || stop.label.get()}</span>
                </Button>
            </Show>
        }
        .into_any(),
        None => send_button().into_any(),
    };
    view! {
        <div class="ob-chat-controls">
            {children.map(|assistant| assistant())}
            {match model {
                #[cfg(feature = "design-gallery")]
                ComposerModel::Run(model) => view! { <ModelPicker state=model disabled/> }.into_any(),
                ComposerModel::Channel { v1, v2, use_v2 } => view! {
                    <Show
                        when=move || use_v2.get()
                        fallback=move || view! { <ModelPicker state=v1 disabled/> }
                    >
                        <ModelPickerV2 state=v2 disabled/>
                    </Show>
                }
                .into_any(),
            }}
            <SkillPicker state=skills disabled/>
            {take_over.map(|(visible, take_over)| view! {
                <Show when=move || visible.get()>
                    <span class="ob-chat-takeover">
                        <Button
                            variant=ButtonVariant::Ghost
                            size=ButtonSize::Small
                            disabled=take_over.disabled
                            loading=take_over.loading
                            on_activate=take_over.run
                        >
                            <IconView icon=Icon::CircleStop size=IconSize::Inline />
                            <span>{move || take_over.label.get()}</span>
                        </Button>
                    </span>
                </Show>
            })}
            <span class="ob-chat-end-actions">
                <button
                    type="button"
                    class="ob-chat-voice-btn"
                    disabled=true
                    aria-label=move || t_string!(i18n, shell.voice_input).to_owned()
                    title=move || t_string!(i18n, shell.voice_input).to_owned()
                >
                    <svg
                        width="16"
                        height="16"
                        viewBox="0 0 16 16"
                        fill="none"
                        aria-hidden="true"
                    >
                        <rect
                            x="5.75"
                            y="1.75"
                            width="4.5"
                            height="7.5"
                            rx="2.25"
                            stroke="currentColor"
                            stroke-width="1.5"
                        />
                        <path
                            d="M3.5 7.5a4.5 4.5 0 0 0 9 0M8 12v2.25M5.75 14.25h4.5"
                            stroke="currentColor"
                            stroke-width="1.5"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                        />
                    </svg>
                </button>
                <span class="ob-chat-send">{action}</span>
            </span>
        </div>
    }
}
