//! One URL-owned single-recipient field backed by the shared Combobox primitive.

use leptos::prelude::*;
use openmybot_contracts::agent::AgentProfile;

use crate::dom_id::bounded_dom_token;
use crate::primitives::{
    Avatar, AvatarSize, Combobox, ComboboxContent, ComboboxEmpty, ComboboxInput, ComboboxItem,
    ComboboxList, bot_mascot_src,
};

/// Select exactly one Server-authorized Agent identity.
#[component]
pub fn RecipientField(
    /// Current Server-authorized choices; a URL-selected hidden Agent may be appended by the owner.
    agents: Signal<Vec<AgentProfile>>,
    /// URL-owned selected Agent identity.
    selected: RwSignal<Option<String>>,
    /// Accessible input name.
    #[prop(into)]
    aria_label: TextProp,
    /// Empty input hint.
    #[prop(into)]
    placeholder: TextProp,
    /// Feedback when filtering leaves no candidates.
    #[prop(into)]
    empty_label: TextProp,
    /// Locks recipient changes while create/begin is in flight or being replayed.
    #[prop(optional, into)]
    disabled: MaybeProp<bool>,
    /// Owner callback that commits the selection to the URL.
    on_select: UnsyncCallback<Option<String>>,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let picker_value = RwSignal::new(
        selected
            .get_untracked()
            .as_deref()
            .map(recipient_option_value),
    );
    Effect::new(move |_| {
        picker_value.set(selected.get().as_deref().map(recipient_option_value));
    });
    let handle_select = UnsyncCallback::new(move |token: Option<String>| {
        on_select.run(resolve_recipient_selection(
            &agents.get_untracked(),
            token.as_deref(),
        ));
    });
    view! {
        <div class="ob-recipient-field">
            <Combobox
                id="channel-new-recipient".to_owned()
                open
                value=picker_value
                disabled
                on_value_change=handle_select
            >
                <ComboboxInput aria_label placeholder />
                <ComboboxContent>
                    <ComboboxEmpty>{move || empty_label.get()}</ComboboxEmpty>
                    <ComboboxList>
                        <For
                            each=move || agents.get()
                            key=|agent| agent.id.clone()
                            children=move |agent| {
                                let option_id = recipient_option_id(agent.id.as_str());
                                let value = recipient_option_value(agent.id.as_str());
                                let label = agent.name.clone();
                                let avatar_seed = agent.avatar_seed.clone();
                                let avatar_name = agent.name.clone();
                                let mascot = bot_mascot_src(&avatar_seed, Some(&avatar_name));
                                let name = agent.name;
                                let role = agent.role_description;
                                view! {
                                    <ComboboxItem id=option_id value label=label.clone()>
                                        <span class="ob-recipient-option-avatar" aria-hidden="true">
                                            <Avatar
                                                principal_id=avatar_seed
                                                name=avatar_name
                                                image_src=mascot
                                                size=AvatarSize::Small
                                            />
                                        </span>
                                        <span class="ob-recipient-option-copy">
                                            <span>{name}</span>
                                            <small>{role}</small>
                                        </span>
                                    </ComboboxItem>
                                }
                            }
                        />
                    </ComboboxList>
                </ComboboxContent>
            </Combobox>
        </div>
    }
}

fn recipient_option_id(agent_id: &str) -> String {
    bounded_dom_token(
        "recipient-option",
        "wrokbot.channels.recipient_dom_id.v1",
        &[agent_id],
    )
}

fn recipient_option_value(agent_id: &str) -> String {
    bounded_dom_token(
        "recipient-value",
        "wrokbot.channels.recipient_value.v1",
        &[agent_id],
    )
}

fn resolve_recipient_selection(agents: &[AgentProfile], token: Option<&str>) -> Option<String> {
    let token = token?;
    agents
        .iter()
        .find(|agent| recipient_option_value(agent.id.as_str()) == token)
        .map(|agent| agent.id.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::agent::AgentVisibility;
    use openmybot_contracts::ids::BotId;

    use crate::dom_id::tests::{assert_valid_dom_id, assert_valid_listbox_value};

    fn agent(id: &str, name: &str) -> AgentProfile {
        AgentProfile {
            id: BotId::new(id),
            name: name.to_owned(),
            title: "Title".to_owned(),
            role_description: "Role".to_owned(),
            avatar_seed: "seed".to_owned(),
            visibility: AgentVisibility::Public,
            endpoint: None,
            has_auth: false,
            has_callback_token: false,
            hidden: false,
            system_owned: false,
            can_manage: false,
            mine: false,
        }
    }

    #[test]
    fn recipient_option_identity_is_stable_bounded_and_selector_safe() {
        let id = recipient_option_id("agent/one?x=1");
        assert_eq!(id, recipient_option_id("agent/one?x=1"));
        assert_ne!(id, recipient_option_id("agent-two"));
        assert_valid_dom_id(&id);
    }

    #[test]
    fn recipient_option_value_is_bounded_and_resolves_raw_agent_id() {
        let long_id = format!("agent/special:{}?x=1&y=中文", "z".repeat(300));
        let a = agent(&long_id, "Alpha");
        let b = agent("agent-two", "Alpha");
        let agents = [a, b];

        let val_a = recipient_option_value(&long_id);
        let val_b = recipient_option_value("agent-two");
        assert_valid_listbox_value(&val_a);
        assert_valid_listbox_value(&val_b);
        assert_ne!(val_a, val_b);

        assert_eq!(
            resolve_recipient_selection(&agents, Some(&val_a)),
            Some(long_id)
        );
        assert_eq!(
            resolve_recipient_selection(&agents, Some(&val_b)),
            Some("agent-two".to_owned())
        );
        assert_eq!(resolve_recipient_selection(&agents, Some("unknown")), None);
        assert_eq!(resolve_recipient_selection(&agents, None), None);
    }
}
