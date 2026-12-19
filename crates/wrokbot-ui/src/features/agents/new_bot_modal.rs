//! Global new-Bot creation modal shared by the Zone 2 sidebar `+` action and `/agents`.

use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use openmybot_contracts::agent::AgentProfile;

use crate::api::bot_chat_href;
use crate::i18n::{t_string, use_i18n};
use crate::primitives::{Dialog, DialogBody, DialogContent};

use super::{AgentEditor, use_agent_directory};

/// Mount-scoped trigger handle for opening or closing the shared new-Bot modal.
#[derive(Clone, Copy)]
pub(crate) struct NewBotModalControl(RwSignal<bool>);

impl NewBotModalControl {
    pub(crate) fn provide() -> Self {
        let control = Self(RwSignal::new(false));
        provide_context(control);
        control
    }

    pub(crate) fn open(self) {
        self.0.set(true);
    }

    pub(crate) fn close(self) {
        self.0.set(false);
    }

    pub(crate) fn is_open(self) -> RwSignal<bool> {
        self.0
    }
}

pub(crate) fn use_new_bot_modal() -> NewBotModalControl {
    expect_context::<NewBotModalControl>()
}

/// Shared modal dialog backed by `POST /api/agents` via `AgentEditor`.
#[component]
pub(crate) fn NewBotModal() -> impl IntoView {
    let i18n = use_i18n();
    let control = use_new_bot_modal();
    let directory = use_agent_directory();
    let navigate = use_navigate();
    let on_saved = UnsyncCallback::new(move |agent: AgentProfile| {
        directory.refresh();
        control.close();
        let href = bot_chat_href(agent.id.as_str()).unwrap_or_else(|_| "/bot".to_owned());
        navigate(&href, Default::default());
    });
    let on_cancel = UnsyncCallback::new(move |_| control.close());

    view! {
        <Dialog id="new-bot-dialog" open=control.is_open()>
            <DialogContent
                title=move || t_string!(i18n, agents.create_title).to_owned()
                description=move || t_string!(i18n, agents.modal_intro).to_owned()
            >
                <DialogBody>
                    <Show when=move || control.is_open().get()>
                        <AgentEditor
                            profile=None
                            in_dialog=true
                            on_saved=on_saved
                            on_cancel=on_cancel
                        />
                    </Show>
                </DialogBody>
            </DialogContent>
        </Dialog>
    }
}
