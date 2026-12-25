//! Shared create/edit Agent form backed only by typed lifecycle APIs.

use leptos::prelude::*;
use openmybot_contracts::agent::{
    AgentAuthInput, AgentConnectionFailure, AgentConnectionTestRequest, AgentMutationRequest,
    AgentProfile, AgentVisibility, MAX_AGENT_AUTH_BYTES, MAX_AGENT_NAME_BYTES,
    MAX_AGENT_ROLE_DESCRIPTION_BYTES, MAX_AGENT_TITLE_BYTES,
};

#[cfg(target_arch = "wasm32")]
use crate::api::{create_agent, test_agent_connection, update_agent};
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    Avatar, AvatarSize, Button, ButtonSize, ButtonVariant, CopyButton, Field, IconSize, IconView,
    Input, InputType, Notice, NoticePresentation, NoticeTone, SecretInput, SecretInputController,
    SecretInputPolicy, SecretInputStatus, Select, SelectContent, SelectItem, SelectTrigger,
    Textarea, bot_mascot_src,
};

use super::templates::{FEATURED_TEMPLATE_COUNT, OFFICIAL_BOT_TEMPLATES, template_center_url};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CreateStep {
    PickTemplate,
    ConfigureForm,
}

/// Detect invisible zero-width or bidirectional control characters in pasted text.
pub(crate) fn contains_hidden_control_unicode(text: &str) -> bool {
    text.chars().any(|ch| {
        matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{FEFF}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
    })
}

/// Create or edit one coworker. Password bytes stay in the DOM until an explicit request and are
/// cleared on submit/cancel; reactive state contains only validation metadata.
#[component]
pub fn AgentEditor(
    /// `None` creates; `Some` edits this authoritative profile.
    profile: Option<AgentProfile>,
    /// Receives the authoritative Server profile after success.
    on_saved: UnsyncCallback<AgentProfile>,
    /// Close without a mutation.
    on_cancel: UnsyncCallback<()>,
    /// Omit the inner heading when already framed by a `DialogContent` header.
    #[prop(optional)]
    in_dialog: bool,
) -> impl IntoView {
    let i18n = use_i18n();
    let editing = profile.is_some();
    let id_prefix = if editing { "agent-edit" } else { "agent" };
    let heading_id = format!("{id_prefix}-editor-title");

    let agent_id = StoredValue::new(profile.as_ref().map(|profile| profile.id.clone()));
    let name = RwSignal::new(
        profile
            .as_ref()
            .map_or_else(String::new, |profile| profile.name.clone()),
    );
    let title = RwSignal::new(
        profile
            .as_ref()
            .map_or_else(String::new, |profile| profile.title.clone()),
    );
    let role = RwSignal::new(
        profile
            .as_ref()
            .map_or_else(String::new, |profile| profile.role_description.clone()),
    );
    let endpoint = RwSignal::new(
        profile
            .as_ref()
            .and_then(|profile| profile.endpoint.clone())
            .unwrap_or_default(),
    );
    let auth = SecretInputController::new(MAX_AGENT_AUTH_BYTES, SecretInputPolicy::Authorization);
    crate::local_confirmation::clear_secret_on_local_confirmation(auth);
    #[cfg(target_arch = "wasm32")]
    let local_confirmation = use_context::<crate::local_confirmation::LocalConfirmationControl>();
    let visibility = RwSignal::new(Some(
        match profile
            .as_ref()
            .map(|profile| profile.visibility)
            .unwrap_or(AgentVisibility::Private)
        {
            AgentVisibility::Public => "public",
            AgentVisibility::Private => "private",
        }
        .to_owned(),
    ));
    let visibility_open = RwSignal::new(false);
    let progressive = in_dialog && !editing;
    let create_step = RwSignal::new(if progressive {
        CreateStep::PickTemplate
    } else {
        CreateStep::ConfigureForm
    });
    let selected_template = RwSignal::new(None::<&'static str>);
    let show_all_templates = RwSignal::new(false);
    let remote_details = NodeRef::<leptos::html::Details>::new();
    let attempted = RwSignal::new(false);
    let pending = RwSignal::new(false);
    let write_lock = crate::configuration_writes::resource_lock(
        crate::configuration_writes::ConfigurationKind::Agents,
        move || {
            agent_id
                .get_value()
                .map(|id| id.as_str().to_owned())
                .unwrap_or_else(|| "$create".into())
        },
    );
    let save_error = RwSignal::new(false);
    let connection_pending = RwSignal::new(false);
    let connection = RwSignal::new(None::<ConnectionState>);
    let connection_generation = RwSignal::new(0_u64);

    Effect::new(move |_| {
        name.track();
        title.track();
        role.track();
        visibility.track();
        endpoint.track();
        auth.revision().track();
        connection.set(None);
        connection_pending.set(false);
        let _ = advance_connection_generation(connection_generation);
    });
    on_cleanup(move || {
        auth.clear();
        let _ = advance_connection_generation(connection_generation);
    });

    let build = move || {
        let secret = auth.take();
        build_agent_request(
            &name.get_untracked(),
            &title.get_untracked(),
            &role.get_untracked(),
            visibility.get_untracked().as_deref(),
            &endpoint.get_untracked(),
            &secret,
        )
    };

    let save = UnsyncCallback::new(move |_| {
        if pending.get_untracked() {
            return;
        }
        attempted.set(true);
        save_error.set(false);
        let Ok(request) = build() else {
            #[cfg(target_arch = "wasm32")]
            if (!openmybot_contracts::text::trim_ecmascript(&endpoint.get_untracked()).is_empty()
                || auth.status().get_untracked() != SecretInputStatus::Empty)
                && let Some(details) = remote_details.get_untracked()
            {
                let _ = details.set_attribute("open", "");
            }
            return;
        };
        pending.set(true);
        connection.set(None);
        connection_pending.set(false);
        let _ = advance_connection_generation(connection_generation);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let outcome = match agent_id.get_value() {
                Some(agent_id) => update_agent(agent_id.as_str(), request).await,
                None => create_agent(request).await,
            };
            pending.set(false);
            match outcome {
                Ok(profile) => on_saved.run(profile),
                Err(_) => save_error.set(true),
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = request;
            pending.set(false);
        }
    });

    let test = move |_| {
        let auth_raw = auth.take();
        connection.set(None);
        let Some(generation) = advance_connection_generation(connection_generation) else {
            connection.set(Some(ConnectionState::Rejected(
                AgentConnectionFailure::Inconclusive,
            )));
            return;
        };
        let endpoint_raw = endpoint.get_untracked();
        let endpoint_value = openmybot_contracts::text::trim_ecmascript(&endpoint_raw);
        if endpoint_value.is_empty() {
            connection.set(Some(ConnectionState::Rejected(
                AgentConnectionFailure::DestinationRejected,
            )));
            return;
        }
        let auth_value = openmybot_contracts::text::trim_ecmascript(&auth_raw);
        let request = AgentConnectionTestRequest {
            endpoint: endpoint_value.to_owned(),
            auth: if auth_value.is_empty() {
                None
            } else {
                match AgentAuthInput::new("Authorization".to_owned(), auth_value.to_owned()) {
                    Ok(auth) => Some(auth),
                    Err(_) => {
                        connection.set(Some(ConnectionState::Rejected(
                            AgentConnectionFailure::Authentication,
                        )));
                        return;
                    }
                }
            },
        };
        connection_pending.set(true);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let outcome = test_agent_connection(request).await;
            if connection_generation.get_untracked() != generation {
                return;
            }
            match outcome {
                Ok(verdict) if verdict.ok => {
                    connection.set(Some(ConnectionState::Working(verdict.events)))
                }
                Ok(verdict) => connection.set(Some(ConnectionState::Rejected(
                    verdict
                        .reason
                        .unwrap_or(AgentConnectionFailure::Inconclusive),
                ))),
                Err(error) => {
                    if error == crate::api::ApiError::LocalConfirmationRequired {
                        auth.clear();
                        crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    }
                    connection.set(Some(ConnectionState::Rejected(
                        AgentConnectionFailure::Inconclusive,
                    )));
                }
            }
            connection_pending.set(false);
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (request, generation);
            connection_pending.set(false);
        }
    };

    let cancel = move |_| {
        auth.clear();
        connection.set(None);
        let _ = advance_connection_generation(connection_generation);
        on_cancel.run(());
    };
    let invalid_name =
        Signal::derive(move || attempted.get() && !bounded_line(&name.get(), MAX_AGENT_NAME_BYTES));
    let invalid_title = Signal::derive(move || {
        attempted.get() && !bounded_line(&title.get(), MAX_AGENT_TITLE_BYTES)
    });
    let invalid_role = Signal::derive(move || {
        let raw = role.get();
        let value = openmybot_contracts::text::trim_ecmascript(&raw);
        attempted.get()
            && (value.is_empty()
                || value.len() > MAX_AGENT_ROLE_DESCRIPTION_BYTES
                || value.as_bytes().contains(&0))
    });
    let form_invalid = agent_form_invalid_signal(
        attempted,
        name,
        title,
        role,
        visibility,
        endpoint,
        auth.status(),
    );
    let locked = Signal::derive(move || pending.get() || write_lock.get());
    let remote_fields = move || {
        view! {
            <Field
                control_id=format!("{id_prefix}-endpoint")
                label=move || t_string!(i18n, agents.endpoint_label).to_owned()
                description=move || t_string!(i18n, agents.endpoint_help).to_owned()
                disabled=locked
            >
                <Input
                    value=endpoint
                    input_type=InputType::Url
                    placeholder="https://agent.example/ag-ui"
                />
            </Field>
            <Field
                control_id=format!("{id_prefix}-auth")
                label=move || t_string!(i18n, agents.auth_label).to_owned()
                description=move || {
                    let mode_help = if editing {
                        t_string!(i18n, agents.auth_edit_help)
                    } else {
                        t_string!(i18n, agents.auth_help)
                    };
                    format!("{} {}", mode_help, t_string!(i18n, common.secret_entry_help))
                }
                invalid=Signal::derive(move || {
                    attempted.get() && auth.status().get() == SecretInputStatus::Invalid
                })
                disabled=locked
            >
                <SecretInput controller=auth placeholder="Bearer …" />
            </Field>
            <div class="ob-agent-connection-row">
                <Button
                    variant=ButtonVariant::Chip
                    size=ButtonSize::Small
                    disabled=Signal::derive(move || {
                        pending.get()
                            || connection_pending.get()
                            || openmybot_contracts::text::trim_ecmascript(&endpoint.get()).is_empty()
                    })
                    on_activate=test
                >
                    {move || if connection_pending.get() {
                        t_string!(i18n, agents.connection_testing).to_owned()
                    } else {
                        t_string!(i18n, agents.connection_test).to_owned()
                    }}
                </Button>
                {move || connection.get().map(|state| view! {
                    <p
                        class="ob-agent-connection-status"
                        data-state=state.token()
                        role="status"
                    >{connection_text(i18n, &state)}</p>
                })}
            </div>
        }
    };
    let external_link_allowed = external_navigation_available();
    let template_url_copy = template_center_url(i18n.get_locale_untracked());
    let has_hidden_unicode = Signal::derive(move || {
        contains_hidden_control_unicode(&name.get())
            || contains_hidden_control_unicode(&title.get())
            || contains_hidden_control_unicode(&role.get())
    });
    let show_template_step =
        Signal::derive(move || progressive && create_step.get() == CreateStep::PickTemplate);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (agent_id, on_saved);

    view! {
        <section
            class="ob-agent-editor"
            aria-labelledby=(!in_dialog).then(|| heading_id.clone())
        >
            {(!in_dialog).then(|| view! {
                <h3 id=heading_id.clone()>
                    {move || if editing {
                        t_string!(i18n, agents.edit_title).to_owned()
                    } else {
                        t_string!(i18n, agents.create_title).to_owned()
                    }}
                </h3>
                <p class="ob-agent-editor-intro">
                    {move || t!(i18n, agents.form_intro)}
                </p>
            })}
            <Show when=move || show_template_step.get()>
                <div class="ob-agent-editor-fields">
                    <div class="ob-bot-template-bar">
                        <span class="text-xs font-medium text-fg-secondary">
                            {move || t!(i18n, agents.templates_label)}
                        </span>
                        <div class="ob-compact-row-actions">
                            <Button
                                id="bot-templates-toggle"
                                variant=ButtonVariant::Chip
                                size=ButtonSize::Small
                                disabled=locked
                                on_activate=move |_| {
                                    show_all_templates.update(|expanded| *expanded = !*expanded);
                                }
                            >
                                <span>
                                    {move || if show_all_templates.get() {
                                        t_string!(i18n, agents.templates_collapse).to_owned()
                                    } else {
                                        t_string!(i18n, agents.templates_expand).to_owned()
                                    }}
                                </span>
                                {move || if show_all_templates.get() {
                                    view! { <IconView icon=Icon::ChevronUp size=IconSize::Inline /> }.into_any()
                                } else {
                                    view! { <IconView icon=Icon::ChevronDown size=IconSize::Inline /> }.into_any()
                                }}
                            </Button>
                            {if external_link_allowed {
                                view! {
                                    <a
                                        class="ob-bot-template-ext"
                                        href=move || template_center_url(i18n.get_locale())
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        referrerpolicy="no-referrer"
                                    >
                                        <span>{move || t!(i18n, agents.template_center)}</span>
                                        <IconView icon=Icon::ExternalLink size=IconSize::Inline />
                                    </a>
                                }
                                .into_any()
                            } else {
                                view! {
                                    <span class="ob-bot-template-ext">
                                        <span>"wrokbot.com/templates"</span>
                                        <CopyButton text=template_url_copy />
                                    </span>
                                }
                                .into_any()
                            }}
                        </div>
                    </div>
                    <div class="ob-bot-template-grid">
                        {move || {
                            let locale = i18n.get_locale();
                            let count = if show_all_templates.get() {
                                OFFICIAL_BOT_TEMPLATES.len()
                            } else {
                                FEATURED_TEMPLATE_COUNT
                            };
                            OFFICIAL_BOT_TEMPLATES[..count]
                                .iter()
                                .copied()
                                .map(|template| {
                                    let template_name = template.name(locale);
                                    let template_title = template.title(locale);
                                    let mascot = bot_mascot_src(template.slug, Some(template_name));
                                    view! {
                                        <button
                                            type="button"
                                            class="ob-bot-template-card"
                                            aria-pressed=move || {
                                                if selected_template.get() == Some(template.slug) {
                                                    "true"
                                                } else {
                                                    "false"
                                                }
                                            }
                                            data-selected=move || {
                                                (selected_template.get() == Some(template.slug))
                                                    .then_some("true")
                                            }
                                            disabled=move || locked.get()
                                            on:click=move |_| {
                                                let active_locale = i18n.get_locale_untracked();
                                                selected_template.set(Some(template.slug));
                                                name.set(template.name(active_locale).to_owned());
                                                title.set(template.title(active_locale).to_owned());
                                                role.set(template.role(active_locale).to_owned());
                                                attempted.set(false);
                                                save_error.set(false);
                                                create_step.set(CreateStep::ConfigureForm);
                                            }
                                        >
                                            <span aria-hidden="true">
                                                <Avatar
                                                    principal_id=template.slug
                                                    name=template_name
                                                    image_src=mascot
                                                    size=AvatarSize::Medium
                                                />
                                            </span>
                                            <span class="ob-compact-row-main">
                                                <strong class="text-sm font-semibold text-fg truncate">
                                                    {template_name}
                                                </strong>
                                                <span class="text-xs text-fg-muted truncate">
                                                    {template_title}
                                                </span>
                                            </span>
                                        </button>
                                    }
                                })
                                .collect_view()
                        }}
                    </div>
                    <button
                        id="bot-template-custom"
                        type="button"
                        class="ob-bot-template-card"
                        data-kind="custom"
                        disabled=move || locked.get()
                        on:click=move |_| {
                            selected_template.set(None);
                            name.set(String::new());
                            title.set(String::new());
                            role.set(String::new());
                            attempted.set(false);
                            save_error.set(false);
                            create_step.set(CreateStep::ConfigureForm);
                        }
                    >
                        <span class="ob-avatar" data-size="md" data-palette="0" aria-hidden="true">
                            <IconView icon=Icon::Plus size=IconSize::Inline />
                        </span>
                        <span class="ob-compact-row-main">
                            <strong class="text-sm font-semibold text-fg truncate">
                                {move || t!(i18n, agents.template_blank)}
                            </strong>
                            <span class="text-xs text-fg-muted truncate">
                                {move || t!(i18n, agents.template_blank_description)}
                            </span>
                        </span>
                        <span class="text-fg-muted" aria-hidden="true">
                            <IconView icon=Icon::ChevronRight size=IconSize::Inline />
                        </span>
                    </button>
                    <div class="ob-bot-template-bar">
                        <span class="text-xs text-fg-muted">
                            {move || t!(i18n, agents.template_honest_note)}
                        </span>
                        <Button
                            variant=ButtonVariant::Ghost
                            disabled=locked
                            on_activate=cancel
                        >{move || t!(i18n, common.cancel)}</Button>
                    </div>
                </div>
            </Show>
            <Show when=move || !show_template_step.get()>
                {progressive.then(|| view! {
                    <div class="ob-bot-template-bar">
                        <Button
                            id="bot-step-back"
                            variant=ButtonVariant::Chip
                            size=ButtonSize::Small
                            disabled=locked
                            on_activate=move |_| {
                                auth.clear();
                                attempted.set(false);
                                save_error.set(false);
                                create_step.set(CreateStep::PickTemplate);
                            }
                        >
                            <IconView icon=Icon::ArrowLeft size=IconSize::Inline />
                            <span>{move || t!(i18n, agents.step_back_templates)}</span>
                        </Button>
                        <span class="flex items-center gap-2 text-xs text-fg-muted">
                            {move || {
                                let locale = i18n.get_locale();
                                let current = name.get();
                                let active_label = selected_template
                                    .get()
                                    .and_then(|slug| {
                                        OFFICIAL_BOT_TEMPLATES
                                            .iter()
                                            .find(|item| item.slug == slug)
                                            .map(|item| item.name(locale).to_owned())
                                    })
                                    .unwrap_or_else(|| {
                                        t_string!(i18n, agents.custom_role_label).to_owned()
                                    });
                                let preview_name = if current.trim().is_empty() {
                                    active_label.clone()
                                } else {
                                    current.clone()
                                };
                                let mascot = bot_mascot_src("new-bot", Some(&current));
                                view! {
                                    <span aria-hidden="true">
                                        <Avatar
                                            principal_id="new-bot"
                                            name=preview_name
                                            image_src=mascot
                                            size=AvatarSize::Small
                                        />
                                    </span>
                                    <span>{active_label}</span>
                                }
                            }}
                        </span>
                    </div>
                })}
                <div class="ob-agent-editor-fields">
                    <Field
                        control_id=format!("{id_prefix}-name")
                        label=move || t_string!(i18n, agents.name_label).to_owned()
                        error=move || t_string!(i18n, agents.name_error).to_owned()
                        invalid=invalid_name
                        disabled=locked
                    >
                        <Input
                            value=name
                            placeholder=move || t_string!(i18n, agents.name_placeholder).to_owned()
                        />
                    </Field>
                    <Field
                        control_id=format!("{id_prefix}-title")
                        label=move || t_string!(i18n, agents.title_label).to_owned()
                        error=move || t_string!(i18n, agents.title_error).to_owned()
                        invalid=invalid_title
                        disabled=locked
                    >
                        <Input
                            value=title
                            placeholder=move || t_string!(i18n, agents.title_placeholder).to_owned()
                        />
                    </Field>
                    <Field
                        control_id=format!("{id_prefix}-role")
                        label=move || t_string!(i18n, agents.role_label).to_owned()
                        description=move || {
                            if !editing {
                                t_string!(i18n, agents.role_template_help).to_owned()
                            } else {
                                String::new()
                            }
                        }
                        error=move || t_string!(i18n, agents.role_error).to_owned()
                        invalid=invalid_role
                        disabled=locked
                    >
                        <Textarea
                            value=role
                            placeholder=move || t_string!(i18n, agents.role_placeholder).to_owned()
                        />
                    </Field>
                    <Show when=move || has_hidden_unicode.get()>
                        <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                            {move || t!(i18n, agents.hidden_unicode_warning)}
                        </Notice>
                    </Show>
                    <Field
                        control_id=format!("{id_prefix}-visibility")
                        label=move || t_string!(i18n, agents.visibility_label).to_owned()
                        disabled=locked
                    >
                        <Select
                            id=format!("{id_prefix}-visibility")
                            open=visibility_open
                            value=visibility
                        >
                            <SelectTrigger
                                aria_label=move || t_string!(i18n, agents.visibility_label).to_owned()
                                placeholder=move || t_string!(i18n, agents.visibility_private).to_owned()
                            />
                            <SelectContent>
                                <SelectItem
                                    id=format!("{id_prefix}-visibility-private")
                                    value="private"
                                    label=move || t_string!(i18n, agents.visibility_private).to_owned()
                                >{move || t!(i18n, agents.visibility_private_help)}</SelectItem>
                                <SelectItem
                                    id=format!("{id_prefix}-visibility-public")
                                    value="public"
                                    label=move || t_string!(i18n, agents.visibility_public).to_owned()
                                >{move || t!(i18n, agents.visibility_public_help)}</SelectItem>
                            </SelectContent>
                        </Select>
                    </Field>
                    {if editing {
                        remote_fields().into_any()
                    } else {
                        view! {
                            <details
                                class="ob-bot-remote-disclosure"
                                node_ref=remote_details
                            >
                                <summary>
                                    <span>{move || t!(i18n, agents.remote_section_toggle)}</span>
                                    <IconView icon=Icon::ChevronRight size=IconSize::Inline />
                                </summary>
                                <div class="ob-agent-editor-fields">{remote_fields()}</div>
                            </details>
                        }
                        .into_any()
                    }}
                </div>
                <Show when=move || form_invalid.get()>
                    <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>{move || t!(i18n, agents.form_error)}</Notice>
                </Show>
                <Show when=move || save_error.get()>
                    <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>{move || t!(i18n, agents.save_error)}</Notice>
                </Show>
                <div class="ob-agent-editor-actions">
                    <Button
                        variant=ButtonVariant::Primary
                        disabled=locked
                        on_activate=move |_| save.run(())
                    >
                        {move || if pending.get() {
                            t_string!(i18n, agents.saving).to_owned()
                        } else if editing {
                            t_string!(i18n, common.save).to_owned()
                        } else {
                            t_string!(i18n, agents.create_action).to_owned()
                        }}
                    </Button>
                    <Button
                        variant=ButtonVariant::Ghost
                        disabled=locked
                        on_activate=cancel
                    >{move || t!(i18n, common.cancel)}</Button>
                </div>
            </Show>
        </section>
    }
}

fn external_navigation_available() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        !crate::api::desktop_transport::is_tauri_host()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum ConnectionState {
    Working(Vec<String>),
    Rejected(AgentConnectionFailure),
}

impl ConnectionState {
    const fn token(&self) -> &'static str {
        match self {
            Self::Working(_) => "working",
            Self::Rejected(_) => "rejected",
        }
    }
}

fn connection_text(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    state: &ConnectionState,
) -> String {
    match state {
        ConnectionState::Working(events) => {
            t_string!(i18n, agents.connection_working, events = events.join(", "),).to_owned()
        }
        ConnectionState::Rejected(AgentConnectionFailure::DestinationRejected) => {
            t_string!(i18n, agents.connection_destination).to_owned()
        }
        ConnectionState::Rejected(AgentConnectionFailure::Unreachable) => {
            t_string!(i18n, agents.connection_unreachable).to_owned()
        }
        ConnectionState::Rejected(AgentConnectionFailure::Authentication) => {
            t_string!(i18n, agents.connection_auth).to_owned()
        }
        ConnectionState::Rejected(AgentConnectionFailure::Protocol) => {
            t_string!(i18n, agents.connection_protocol).to_owned()
        }
        ConnectionState::Rejected(AgentConnectionFailure::Inconclusive) => {
            t_string!(i18n, agents.connection_inconclusive).to_owned()
        }
    }
}

fn build_agent_request(
    name: &str,
    title: &str,
    role: &str,
    visibility: Option<&str>,
    endpoint: &str,
    auth: &str,
) -> Result<AgentMutationRequest, ()> {
    let name = openmybot_contracts::text::trim_ecmascript(name);
    let title = openmybot_contracts::text::trim_ecmascript(title);
    let role = openmybot_contracts::text::trim_ecmascript(role);
    let endpoint = openmybot_contracts::text::trim_ecmascript(endpoint);
    let auth = openmybot_contracts::text::trim_ecmascript(auth);
    if !bounded_line(name, MAX_AGENT_NAME_BYTES)
        || !bounded_line(title, MAX_AGENT_TITLE_BYTES)
        || role.is_empty()
        || role.len() > MAX_AGENT_ROLE_DESCRIPTION_BYTES
        || role.as_bytes().contains(&0)
    {
        return Err(());
    }
    let visibility = match visibility {
        Some("public") => AgentVisibility::Public,
        Some("private") => AgentVisibility::Private,
        _ => return Err(()),
    };
    let endpoint = (!endpoint.is_empty()).then(|| endpoint.to_owned());
    let auth = if auth.is_empty() {
        None
    } else {
        if endpoint.is_none() {
            return Err(());
        }
        Some(AgentAuthInput::new("Authorization".to_owned(), auth.to_owned()).map_err(|_| ())?)
    };
    Ok(AgentMutationRequest {
        name: name.to_owned(),
        title: title.to_owned(),
        role_description: role.to_owned(),
        visibility,
        endpoint,
        auth,
    })
}

fn bounded_line(value: &str, maximum: usize) -> bool {
    let value = openmybot_contracts::text::trim_ecmascript(value);
    !value.is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}

fn agent_form_invalid_signal(
    attempted: RwSignal<bool>,
    name: RwSignal<String>,
    title: RwSignal<String>,
    role: RwSignal<String>,
    visibility: RwSignal<Option<String>>,
    endpoint: RwSignal<String>,
    auth: ReadSignal<SecretInputStatus>,
) -> Signal<bool> {
    Signal::derive(move || {
        attempted.get()
            && name.with(|name| {
                title.with(|title| {
                    role.with(|role| {
                        visibility.with(|visibility| {
                            endpoint.with(|endpoint| {
                                let auth_state = auth.get();
                                auth_state == SecretInputStatus::Invalid
                                    || (auth_state == SecretInputStatus::Valid
                                        && openmybot_contracts::text::trim_ecmascript(endpoint)
                                            .is_empty())
                                    || build_agent_request(
                                        name,
                                        title,
                                        role,
                                        visibility.as_deref(),
                                        endpoint,
                                        "",
                                    )
                                    .is_err()
                            })
                        })
                    })
                })
            })
    })
}

fn advance_connection_generation(generation: RwSignal<u64>) -> Option<u64> {
    generation
        .try_update(|current| {
            let next = current.checked_add(1)?;
            *current = next;
            Some(next)
        })
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempted_form_error_reacts_to_corrected_fields_and_endpoint() {
        let owner = Owner::new();
        owner.with(|| {
            let attempted = RwSignal::new(false);
            let name = RwSignal::new(String::new());
            let title = RwSignal::new(String::new());
            let role = RwSignal::new(String::new());
            let visibility = RwSignal::new(Some("private".to_owned()));
            let endpoint = RwSignal::new(String::new());
            let auth = RwSignal::new(SecretInputStatus::Empty);
            let invalid = agent_form_invalid_signal(
                attempted,
                name,
                title,
                role,
                visibility,
                endpoint,
                auth.read_only(),
            );

            assert!(!invalid.get());
            attempted.set(true);
            assert!(invalid.get());
            name.set("Agent".to_owned());
            title.set("Title".to_owned());
            role.set("Role".to_owned());
            assert!(!invalid.get());

            auth.set(SecretInputStatus::Valid);
            assert!(invalid.get());
            endpoint.set("https://agent.example/ag-ui".to_owned());
            assert!(!invalid.get());
        });
    }

    #[test]
    fn form_is_full_closed_and_never_allows_auth_without_remote_endpoint() {
        let managed =
            build_agent_request(" Agent ", " Title ", " Role ", Some("private"), "", "").unwrap();
        assert_eq!(managed.name, "Agent");
        assert!(managed.endpoint.is_none());
        assert!(managed.auth.is_none());
        assert!(
            build_agent_request(
                "Agent",
                "Title",
                "Role",
                Some("private"),
                "",
                "Bearer secret",
            )
            .is_err()
        );
        let remote = build_agent_request(
            "Agent",
            "Title",
            "Role",
            Some("public"),
            "https://agent.example/ag-ui",
            "Bearer secret",
        )
        .unwrap();
        assert_eq!(remote.visibility, AgentVisibility::Public);
        assert_eq!(
            remote.endpoint.as_deref(),
            Some("https://agent.example/ag-ui")
        );
        assert_eq!(remote.auth.unwrap().expose_value(), "Bearer secret");
    }

    #[test]
    fn hidden_control_unicode_detector_catches_zero_width_and_bidi_controls_only() {
        assert!(!contains_hidden_control_unicode(
            "请帮我整理会议行动清单\nSummarize key actions (v1.0)!"
        ));
        for ch in [
            '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{FEFF}', '\u{202A}',
            '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
            '\u{2069}',
        ] {
            let sample = format!("normal{ch}text");
            assert!(
                contains_hidden_control_unicode(&sample),
                "expected hidden control U+{:04X} to be flagged",
                ch as u32
            );
        }
    }
}
