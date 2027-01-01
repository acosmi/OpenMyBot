//! Compact roster card for one server-authorized Agent projection.

use core::fmt::Write as _;

use leptos::prelude::*;
use openmybot_contracts::agent::{AgentProfile, AgentVisibility};
use sha2::{Digest, Sha256};

use crate::api::agent_profile_href;
use crate::i18n::{t, use_i18n};
use crate::icons::Icon;
use crate::locale_policy::detect_cjk_lang;
use crate::primitives::{Avatar, AvatarSize, IconSize, IconView, bot_mascot_src};

/// Render one navigable coworker card using only fields already authorized by the Server.
#[component]
pub fn AgentCard(
    /// Server-authorized, secret-free projection.
    agent: AgentProfile,
    /// Optional same-origin destination for contexts that launch rather than inspect an Agent.
    #[prop(optional, into)]
    href: Option<String>,
) -> impl IntoView {
    let i18n = use_i18n();
    let href = href.unwrap_or_else(|| {
        agent_profile_href(agent.id.as_str()).expect("server Agent id must be route-safe")
    });
    assert_internal_card_href(&href);
    let dom_id = card_dom_id(agent.id.as_str());
    let avatar_seed = agent.avatar_seed.clone();
    let avatar_name = agent.name.clone();
    let mascot = bot_mascot_src(&avatar_seed, Some(&avatar_name));
    let is_remote = agent.endpoint.is_some();
    let is_public = agent.visibility == AgentVisibility::Public;
    let lang_sample = format!("{} {}", agent.name, agent.role_description);
    let card_lang = Memo::new(move |_| detect_cjk_lang(&lang_sample, i18n.get_locale()));
    let name = agent.name;
    let role_description = agent.role_description;
    view! {
        <a id=dom_id class="ob-agent-card" href=href>
            <span class="ob-agent-card-avatar" aria-hidden="true">
                <Avatar
                    principal_id=avatar_seed
                    name=avatar_name
                    image_src=mascot
                    size=AvatarSize::Medium
                />
            </span>
            <span class="ob-agent-card-copy" lang=move || card_lang.get()>
                <span class="ob-agent-card-head">
                    <span class="ob-agent-card-name">{name}</span>
                    <span class="ob-agent-card-badges">
                        <span class="ob-agent-card-badge">
                            {move || if is_remote {
                                t!(i18n, agents.kind_remote).into_any()
                            } else {
                                t!(i18n, agents.kind_builtin).into_any()
                            }}
                        </span>
                        <span class="ob-agent-card-badge">
                            {move || if is_public {
                                t!(i18n, agents.visibility_public).into_any()
                            } else {
                                t!(i18n, agents.visibility_private).into_any()
                            }}
                        </span>
                    </span>
                </span>
                <span class="ob-agent-card-role">{role_description}</span>
            </span>
            <span class="ob-agent-card-chevron" aria-hidden="true">
                <IconView icon=Icon::ChevronRight size=IconSize::Inline />
            </span>
        </a>
    }
}

fn assert_internal_card_href(href: &str) {
    assert!(
        href.starts_with('/')
            && !href.starts_with("//")
            && href.len() <= 2048
            && !href
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b'\\'),
        "AgentCard href must be one bounded same-origin path"
    );
}

fn card_dom_id(agent_id: &str) -> String {
    let mut id = String::from("agent-card-");
    for byte in Sha256::digest(agent_id.as_bytes()) {
        write!(&mut id, "{byte:02x}").expect("writing to String cannot fail");
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_focus_id_is_stable_bounded_and_selector_safe() {
        let first = card_dom_id("agent/one?x=1");
        assert_eq!(first, card_dom_id("agent/one?x=1"));
        assert_ne!(first, card_dom_id("agent-two"));
        assert!(first.len() <= 128);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        );
        assert_internal_card_href("/channel/new?agent=agent-one");
    }

    #[test]
    #[should_panic(expected = "same-origin")]
    fn card_refuses_an_external_launch_destination() {
        assert_internal_card_href("https://attacker.example/channel/new");
    }
}
