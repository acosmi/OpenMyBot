//! Model-service settings. Personal custom inventory uses the authoritative management API.
mod account_bridge;
mod form;
mod oauth_login_shared;
mod revision;
pub(crate) mod sdk_gateway;
mod state;
use crate::api::model_connections::WriteError;
use crate::features::channels::composer::models::{DirectoryStatus, ModelDirectory};
use crate::{
    features::layout::{
        DetailPanel, DetailPanelLayout, DetailPanelMain, PageHeader, PageSection, PageShell,
        PageWidth, editor_location::EditorLocation,
    },
    i18n::{t, t_string, td_string, use_i18n},
    icons::Icon,
    primitives::{IconSize, IconView, NoticeTone},
};
use form::{EditTarget, ModelDeleteDialog, ModelEditor};
use leptos::prelude::*;
pub(crate) use state::ModelActions;
use state::Status;

/// Pure UI top filter for `/settings/models` (`UI spec v5.3` §8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelSourceFilter {
    All,
    SdkGateway,
    AccountBridge,
    Custom,
}

impl ModelSourceFilter {
    const ALL: [Self; 4] = [
        Self::All,
        Self::SdkGateway,
        Self::AccountBridge,
        Self::Custom,
    ];

    const fn shows_sdk_gateway(self) -> bool {
        matches!(self, Self::All | Self::SdkGateway)
    }

    const fn shows_account_bridge(self) -> bool {
        matches!(self, Self::All | Self::AccountBridge)
    }

    const fn shows_custom(self) -> bool {
        matches!(self, Self::All | Self::Custom)
    }
}

/// Personal custom-model management and gateway/account integration settings (`UI spec v5.3` §8.1).
#[component]
pub fn ModelServicesPage() -> impl IntoView {
    let i18n = use_i18n();
    let source_filter = RwSignal::new(ModelSourceFilter::All);
    let editor = EditorLocation::new(&["model-new", "model-edit", "model-delete"]);
    let target = Memo::new(move |_| {
        let selected = editor.selection.get()?;
        match selected.kind {
            "model-new" => Some(EditTarget::Create),
            "model-edit" => selected.target.map(EditTarget::Edit),
            "model-delete" => selected.target.map(EditTarget::Delete),
            _ => None,
        }
    });
    let page_open = Signal::derive(move || {
        target
            .get()
            .is_some_and(|target| !matches!(target, EditTarget::Delete(_)))
    });
    let close = UnsyncCallback::new(move |_| editor.close());
    view! {
        <DetailPanelLayout open=page_open>
        <DetailPanelMain>
        <div id="model-services-focus" tabindex="-1">
        <PageShell width=PageWidth::Content>
            <PageHeader
                heading_id="model-services-title"
                title=move || t_string!(i18n, models.title).to_owned()
                description=move || t_string!(i18n, models.description).to_owned()
            />
            <div
                class="ob-onboarding-steps"
                role="tablist"
                aria-label=move || t_string!(i18n, models.filter_label).to_owned()
            >
                {ModelSourceFilter::ALL
                    .into_iter()
                    .map(|item| {
                        let label = move || match item {
                            ModelSourceFilter::All => t_string!(i18n, models.filter_all),
                            ModelSourceFilter::SdkGateway => t_string!(i18n, models.filter_acosmi),
                            ModelSourceFilter::AccountBridge => t_string!(i18n, models.filter_bridge),
                            ModelSourceFilter::Custom => t_string!(i18n, models.filter_custom),
                        };
                        view! {
                            <button
                                type="button"
                                role="tab"
                                class="ob-onboarding-step"
                                aria-selected=move || (source_filter.get() == item).to_string()
                                on:click=move |_| source_filter.set(item)
                            >
                                {label}
                            </button>
                        }
                    })
                    .collect_view()}
            </div>
            <div hidden=move || !source_filter.get().shows_sdk_gateway()>
                <PageSection
                    heading_id="model-sdk-gateway"
                    title=move || t_string!(i18n, models.gateway).to_owned()
                >
                    <sdk_gateway::SdkGatewaySection />
                </PageSection>
            </div>
            <div hidden=move || !source_filter.get().shows_account_bridge()>
                <PageSection
                    heading_id="model-account-bridge"
                    title=move || t_string!(i18n, models.bridge).to_owned()
                >
                    <account_bridge::AccountBridgeSection />
                </PageSection>
            </div>
            <div hidden=move || !source_filter.get().shows_custom()>
                <PageSection
                    heading_id="model-custom"
                    title=move || t_string!(i18n, models.custom).to_owned()
                >
                    <CustomConnections editor/>
                </PageSection>
            </div>
            <div class="ob-readonly-capability-bar" role="status">
                <span>{move || t!(i18n, models.local_pending)}</span>
            </div>
        </PageShell>
        </div>
        </DetailPanelMain>
        <DetailPanel id="model-dialog" open=page_open return_focus_id="model-services-focus" on_close=close
            title=move || if target.get()==Some(EditTarget::Create) {t_string!(i18n, models.custom_add).to_owned()} else {t_string!(i18n, models.edit).to_owned()}>
            {move || target.get().filter(|target| !matches!(target, EditTarget::Delete(_)))
                .map(|target| view! { <ModelEditor target close/> })}
        </DetailPanel>
        {move || target.get().filter(|target| matches!(target, EditTarget::Delete(_)))
            .map(|target| view! { <ModelDeleteDialog target close/> })}
        </DetailPanelLayout>
    }
}

#[component]
fn CustomConnections(editor: EditorLocation) -> impl IntoView {
    let i18n = use_i18n();
    let actions = expect_context::<ModelActions>();
    let directory = expect_context::<ModelDirectory>();
    if directory.status.get_untracked() == DirectoryStatus::Idle {
        directory.reload();
    }
    let reading = Signal::derive(move || {
        matches!(
            directory.status.get(),
            DirectoryStatus::Idle | DirectoryStatus::Loading
        )
    });
    let directory_ready = Signal::derive(move || directory.status.get() == DirectoryStatus::Ready);
    let locked = Signal::derive(move || !directory_ready.get() || actions.status.get().locked());
    let open = UnsyncCallback::new(move |selection| {
        if locked.get_untracked() {
            return;
        }
        actions.status.set(Status::Idle);
        match selection {
            EditTarget::Create => editor.open("model-new", None),
            EditTarget::Edit(id) => editor.open("model-edit", Some(id)),
            EditTarget::Delete(id) => editor.open("model-delete", Some(id)),
        }
    });
    view! {
        <div class="ob-model-card">
            <div class="ob-model-card-head">
                <p class="text-xs text-fg-muted m-0">{move || t!(i18n, models.saved_boundary)}</p>
                <div class="ob-compact-row-actions">
                    <button
                        type="button"
                        class="ob-button"
                        data-variant="chip"
                        data-size="sm"
                        disabled=move || reading.get() || actions.status.get() == Status::Pending
                        on:click=move |_| directory.reload()
                    >
                        <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                        {move || t!(i18n, models.refresh)}
                    </button>
                    {move || (directory.status.get() == DirectoryStatus::Ready).then(|| view! {
                        <button
                            id="model-create"
                            type="button"
                            class="ob-button"
                            data-variant="primary"
                            data-size="sm"
                            disabled=move || locked.get()
                            on:click=move |_| open.run(EditTarget::Create)
                        >
                            <IconView icon=Icon::Plus size=IconSize::Inline />
                            {move || t!(i18n, models.custom_add)}
                        </button>
                    })}
                </div>
            </div>
            {move || {
                let locale = i18n.get_locale();
                match actions.status.get() {
                    Status::Pending => view! {
                        <div class="ob-model-card-row">
                            <p class="ob-preference-saving m-0" role="status">{td_string!(locale, models.saving)}</p>
                        </div>
                    }.into_any(),
                    Status::Saved => view! {
                        <div class="ob-model-card-row">
                            <p class="ob-preference-saving m-0" role="status">{td_string!(locale, models.saved)}</p>
                        </div>
                    }.into_any(),
                    Status::Failed(WriteError::Unknown) => view! {
                        <div class="ob-model-card-row">
                            {oauth_login_shared::render_inline_notices(vec![(
                                NoticeTone::Error,
                                td_string!(locale, models.unknown).to_owned(),
                            )])}
                        </div>
                    }.into_any(),
                    _ => ().into_any(),
                }
            }}
            {move || {
                let locale = i18n.get_locale();
                if reading.get() {
                    return view! {
                        <div class="ob-model-card-row">
                            <p class="ob-loading m-0" role="status">{td_string!(locale, common.loading)}</p>
                        </div>
                    }.into_any();
                }
                if directory.status.get() == DirectoryStatus::Failed {
                    return view! {
                        <div class="ob-model-card-row">
                            {oauth_login_shared::render_inline_notices(vec![(
                                NoticeTone::Error,
                                td_string!(locale, models.load_failed).to_owned(),
                            )])}
                        </div>
                    }.into_any();
                }
                let rows = directory.rows.get();
                if rows.is_empty() {
                    return view! {
                        <div class="ob-model-card-row">
                            <p class="text-xs text-fg-muted m-0">{td_string!(locale, models.empty)}</p>
                        </div>
                    }.into_any();
                }
                let is_locked = locked.get();
                let edit_label = td_string!(locale, models.edit);
                let remove_label = td_string!(locale, models.remove);
                rows.into_iter()
                    .map(|row| {
                        let edit_id = row.id.clone();
                        let delete_id = row.id;
                        let enabled = row.enabled;
                        let label = match row.protocol {
                            openmybot_contracts::model_connections::CustomModelProtocol::OpenaiChatCompletions => "OpenAI · Chat Completions",
                            openmybot_contracts::model_connections::CustomModelProtocol::OpenaiResponses => "OpenAI · Responses",
                            openmybot_contracts::model_connections::CustomModelProtocol::AnthropicMessages => "Anthropic · Messages",
                        };
                        let state_text = if enabled {
                            td_string!(locale, models.enabled)
                        } else {
                            td_string!(locale, models.disabled)
                        };
                        let key_text = if row.has_credential {
                            td_string!(locale, models.key_stored)
                        } else {
                            td_string!(locale, models.key_missing)
                        };
                        view! {
                            <div class="ob-model-card-row">
                                <div class="ob-compact-row-main">
                                    <div class="flex flex-wrap items-center gap-2 min-w-0">
                                        <strong class="text-sm font-semibold text-fg truncate">{row.name}</strong>
                                        <code class="text-xs font-mono text-fg-secondary">{row.model}</code>
                                        <span class="inline-flex items-center gap-1 text-xs text-fg-secondary">
                                            <span class="ob-status-dot" data-tone=if enabled { "ready" } else { "muted" } aria-hidden="true" />
                                            <span>{state_text}</span>
                                        </span>
                                    </div>
                                    <div class="ob-compact-row-meta">
                                        <span>{label}</span>
                                        <span>"·"</span>
                                        <span class="truncate">{row.endpoint}</span>
                                        <span>"·"</span>
                                        <span>{key_text}</span>
                                    </div>
                                </div>
                                <div class="ob-compact-row-actions">
                                    <button
                                        type="button"
                                        class="ob-button"
                                        data-variant="chip"
                                        data-size="sm"
                                        disabled=is_locked
                                        on:click=move |_| open.run(EditTarget::Edit(edit_id.clone()))
                                    >
                                        {edit_label}
                                    </button>
                                    <button
                                        type="button"
                                        class="ob-button"
                                        data-variant="danger-text"
                                        data-size="sm"
                                        disabled=is_locked
                                        on:click=move |_| open.run(EditTarget::Delete(delete_id.clone()))
                                    >
                                        {remove_label}
                                    </button>
                                </div>
                            </div>
                        }
                    })
                    .collect_view()
                    .into_any()
            }}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::ModelSourceFilter;

    #[test]
    fn model_source_filter_shows_exact_sections_without_dropping_any_source() {
        assert!(ModelSourceFilter::All.shows_sdk_gateway());
        assert!(ModelSourceFilter::All.shows_account_bridge());
        assert!(ModelSourceFilter::All.shows_custom());

        assert!(ModelSourceFilter::SdkGateway.shows_sdk_gateway());
        assert!(!ModelSourceFilter::SdkGateway.shows_account_bridge());
        assert!(!ModelSourceFilter::SdkGateway.shows_custom());

        assert!(!ModelSourceFilter::AccountBridge.shows_sdk_gateway());
        assert!(ModelSourceFilter::AccountBridge.shows_account_bridge());
        assert!(!ModelSourceFilter::AccountBridge.shows_custom());

        assert!(!ModelSourceFilter::Custom.shows_sdk_gateway());
        assert!(!ModelSourceFilter::Custom.shows_account_bridge());
        assert!(ModelSourceFilter::Custom.shows_custom());
    }
}
