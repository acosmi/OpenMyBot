//! Administrator-managed deployment-owned SAML/OIDC providers.

use leptos::prelude::*;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::identity_provider::IdentityProviderEditContext;
use openmybot_contracts::identity_provider::{
    MAX_IDENTITY_PROVIDER_ATTRIBUTE_NAME_BYTES, MAX_IDENTITY_PROVIDER_CLIENT_ID_BYTES,
    MAX_IDENTITY_PROVIDER_CLIENT_SECRET_BYTES, MAX_IDENTITY_PROVIDER_METADATA_BYTES,
    MAX_IDENTITY_PROVIDER_URL_BYTES, MAX_IDENTITY_PROVIDER_VERSION_BYTES, MAX_SAML_ENTITY_ID_BYTES,
    RegisterIdentityProviderRequest, RegisteredIdentityProvider, SsoProtocol,
};

#[cfg(target_arch = "wasm32")]
use crate::api::{
    ApiError, load_identity_provider_edit_context, load_identity_providers, load_saml_sp_metadata,
    register_identity_provider, remove_identity_provider, update_identity_provider,
};
use crate::api::{
    canonical_identity_provider_domains, valid_identity_provider_group_claim_path,
    valid_identity_provider_id,
};
use crate::features::layout::{
    DetailPanel, DetailPanelLayout, DetailPanelMain, PageEmpty, PageHeader, PageRows, PageSection,
    PageShell, PageWidth, editor_location::EditorLocation,
};
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, CopyButton, Field, IconSize, IconView, Input, InputType,
    Notice, NoticePresentation, NoticeTone, SecretInput, SecretInputController, SecretInputPolicy,
    SecretInputStatus, Textarea,
};

const EDITOR_REGISTER: &str = "sso-register";
const EDITOR_EDIT: &str = "sso-edit";
const EDITOR_SP_METADATA: &str = "sso-sp-metadata";

#[derive(Clone, Debug, PartialEq, Eq)]
enum PanelMode {
    Register,
    Edit(String),
    SpMetadata(String),
}

impl PanelMode {
    fn from_selection(
        selection: Option<crate::features::layout::editor_location::EditorSelection>,
    ) -> Option<Self> {
        let selection = selection?;
        match selection.kind {
            EDITOR_REGISTER => Some(Self::Register),
            EDITOR_EDIT => selection
                .target
                .filter(|id| valid_identity_provider_id(id))
                .map(Self::Edit),
            EDITOR_SP_METADATA => selection
                .target
                .filter(|id| valid_identity_provider_id(id))
                .map(Self::SpMetadata),
            _ => None,
        }
    }

    fn target_id(&self) -> Option<&str> {
        match self {
            Self::Register => None,
            Self::Edit(id) | Self::SpMetadata(id) => Some(id.as_str()),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum GroupNormalizationChoice {
    #[default]
    Exact,
    TrimLowercase,
}

impl GroupNormalizationChoice {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::TrimLowercase => "trim_lowercase",
        }
    }

    #[cfg(any(target_arch = "wasm32", test))]
    fn from_wire(raw: Option<&str>) -> Self {
        match raw {
            Some("trim_lowercase") => Self::TrimLowercase,
            _ => Self::Exact,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
enum EditLoadError {
    NotFound,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
enum SubmitError {
    Failed,
    Conflict,
    NotFound,
    SessionNotFresh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
enum RemovalError {
    Failed,
    SessionNotFresh,
}

#[derive(Clone, Copy)]
struct DraftSignals {
    protocol: RwSignal<SsoProtocol>,
    provider_id: RwSignal<String>,
    domain: RwSignal<String>,
    issuer: RwSignal<String>,
    entry_point: RwSignal<String>,
    metadata: RwSignal<String>,
    email_attribute: RwSignal<String>,
    group_attribute: RwSignal<String>,
    client_id: RwSignal<String>,
    client_secret: SecretInputController,
    group_claim_path: RwSignal<String>,
    group_normalization: RwSignal<GroupNormalizationChoice>,
}

struct RegistrationDraft {
    protocol: SsoProtocol,
    provider_id: String,
    domain: String,
    issuer: String,
    entry_point: String,
    metadata: String,
    email_attribute: String,
    group_attribute: String,
    client_id: String,
    client_secret: zeroize::Zeroizing<String>,
    group_claim_path: String,
    group_normalization: GroupNormalizationChoice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DraftField {
    ProviderId,
    Domain,
    Issuer,
    EntryPoint,
    Metadata,
    EmailAttribute,
    GroupAttribute,
    ClientId,
    ClientSecret,
    GroupClaimPath,
    ExpectedVersion,
}

impl DraftSignals {
    fn new() -> Self {
        Self {
            protocol: RwSignal::new(SsoProtocol::Saml),
            provider_id: RwSignal::new(String::new()),
            domain: RwSignal::new(String::new()),
            issuer: RwSignal::new(String::new()),
            entry_point: RwSignal::new(String::new()),
            metadata: RwSignal::new(String::new()),
            email_attribute: RwSignal::new(String::new()),
            group_attribute: RwSignal::new(String::new()),
            client_id: RwSignal::new(String::new()),
            client_secret: SecretInputController::new(
                MAX_IDENTITY_PROVIDER_CLIENT_SECRET_BYTES,
                SecretInputPolicy::OpaqueToken,
            ),
            group_claim_path: RwSignal::new(String::new()),
            group_normalization: RwSignal::new(GroupNormalizationChoice::Exact),
        }
    }

    fn snapshot(self) -> RegistrationDraft {
        RegistrationDraft {
            protocol: self.protocol.get_untracked(),
            provider_id: self.provider_id.get_untracked(),
            domain: self.domain.get_untracked(),
            issuer: self.issuer.get_untracked(),
            entry_point: self.entry_point.get_untracked(),
            metadata: self.metadata.get_untracked(),
            email_attribute: self.email_attribute.get_untracked(),
            group_attribute: self.group_attribute.get_untracked(),
            client_id: self.client_id.get_untracked(),
            client_secret: self.client_secret.take(),
            group_claim_path: self.group_claim_path.get_untracked(),
            group_normalization: self.group_normalization.get_untracked(),
        }
    }

    fn clear(self) {
        self.protocol.set(SsoProtocol::Saml);
        self.provider_id.set(String::new());
        self.domain.set(String::new());
        self.issuer.set(String::new());
        self.entry_point.set(String::new());
        self.metadata.set(String::new());
        self.email_attribute.set(String::new());
        self.group_attribute.set(String::new());
        self.client_id.set(String::new());
        self.client_secret.clear();
        self.group_claim_path.set(String::new());
        self.group_normalization
            .set(GroupNormalizationChoice::Exact);
    }

    #[cfg(target_arch = "wasm32")]
    fn hydrate_from_edit_context(self, context: &IdentityProviderEditContext) {
        self.clear();
        self.protocol.set(context.protocol);
        self.provider_id.set(context.provider_id.clone());
        self.domain.set(context.domain.clone());
        self.issuer.set(context.issuer.clone());
        if let Some(oidc) = &context.oidc {
            self.client_id.set(oidc.client_id.clone());
            self.group_claim_path
                .set(oidc.group_claim_path.clone().unwrap_or_default());
            self.group_normalization
                .set(GroupNormalizationChoice::from_wire(
                    oidc.group_normalization.as_deref(),
                ));
        }
        if let Some(saml) = &context.saml {
            self.entry_point.set(saml.entry_point.clone());
            self.email_attribute.set(saml.email_attribute.clone());
            self.group_attribute
                .set(saml.group_attribute.clone().unwrap_or_default());
            self.group_normalization
                .set(GroupNormalizationChoice::from_wire(
                    saml.group_normalization.as_deref(),
                ));
        }
    }
}

/// Dynamic provider list plus a route-owned SAML/OIDC register, edit, and SP metadata panel.
#[component]
pub fn AdminIdentityProvidersPage() -> impl IntoView {
    let i18n = use_i18n();
    let providers = RwSignal::new(Vec::<RegisteredIdentityProvider>::new());
    let loading = RwSignal::new(false);
    let load_error = RwSignal::new(false);
    let editor = EditorLocation::new(&[EDITOR_REGISTER, EDITOR_EDIT, EDITOR_SP_METADATA]);
    let panel_mode = Memo::new(move |_| PanelMode::from_selection(editor.selection.get()));
    let dialog_open = Signal::derive(move || panel_mode.get().is_some());
    let is_edit_mode = Signal::derive(move || matches!(panel_mode.get(), Some(PanelMode::Edit(_))));
    let is_sp_metadata_mode =
        Signal::derive(move || matches!(panel_mode.get(), Some(PanelMode::SpMetadata(_))));

    let draft = DraftSignals::new();
    crate::local_confirmation::clear_secret_on_local_confirmation(draft.client_secret);
    let submit_attempted = RwSignal::new(false);
    let registration_pending = RwSignal::new(false);
    let submit_error = RwSignal::new(None::<SubmitError>);

    let edit_loading = RwSignal::new(false);
    let edit_load_error = RwSignal::new(None::<EditLoadError>);
    let edit_version = RwSignal::new(None::<String>);
    let original_had_group_mapping = RwSignal::new(false);

    let sp_metadata = RwSignal::new(None::<String>);
    let sp_metadata_loading = RwSignal::new(false);
    let sp_metadata_error = RwSignal::new(None::<EditLoadError>);
    let sp_download_error = RwSignal::new(false);

    let write_lock = crate::configuration_writes::resource_lock(
        crate::configuration_writes::ConfigurationKind::IdentityProviders,
        move || {
            panel_mode
                .get()
                .and_then(|mode| mode.target_id().map(str::to_owned))
                .unwrap_or_else(|| draft.provider_id.get().trim().to_owned())
        },
    );
    let removing = RwSignal::new(None::<String>);
    let removal_error = RwSignal::new(None::<RemovalError>);
    let page_owner = StoredValue::new(Owner::current());
    let form_generation = RwSignal::new(0_u64);

    let reload_edit = move |provider_id: String| {
        let next_generation = form_generation.get_untracked().wrapping_add(1);
        form_generation.set(next_generation);
        draft.clear();
        draft.provider_id.set(provider_id.clone());
        submit_attempted.set(false);
        submit_error.set(None);
        edit_version.set(None);
        original_had_group_mapping.set(false);
        request_edit_context(
            provider_id,
            next_generation,
            form_generation,
            draft,
            edit_loading,
            edit_load_error,
            edit_version,
            original_had_group_mapping,
            providers,
            loading,
            load_error,
            page_owner,
        );
    };

    let reload_sp_metadata = move |provider_id: String| {
        let next_generation = form_generation.get_untracked().wrapping_add(1);
        form_generation.set(next_generation);
        sp_metadata.set(None);
        sp_download_error.set(false);
        request_sp_metadata(
            provider_id,
            next_generation,
            form_generation,
            sp_metadata,
            sp_metadata_loading,
            sp_metadata_error,
            page_owner,
        );
    };

    Effect::new(move |_| {
        let mode = panel_mode.get();
        let next_generation = form_generation.get_untracked().wrapping_add(1);
        form_generation.set(next_generation);
        draft.clear();
        submit_attempted.set(false);
        submit_error.set(None);
        edit_loading.set(false);
        edit_load_error.set(None);
        edit_version.set(None);
        original_had_group_mapping.set(false);
        sp_metadata.set(None);
        sp_metadata_loading.set(false);
        sp_metadata_error.set(None);
        sp_download_error.set(false);
        match mode {
            Some(PanelMode::Register) | None => {}
            Some(PanelMode::Edit(provider_id)) => {
                draft.provider_id.set(provider_id.clone());
                request_edit_context(
                    provider_id,
                    next_generation,
                    form_generation,
                    draft,
                    edit_loading,
                    edit_load_error,
                    edit_version,
                    original_had_group_mapping,
                    providers,
                    loading,
                    load_error,
                    page_owner,
                );
            }
            Some(PanelMode::SpMetadata(provider_id)) => {
                request_sp_metadata(
                    provider_id,
                    next_generation,
                    form_generation,
                    sp_metadata,
                    sp_metadata_loading,
                    sp_metadata_error,
                    page_owner,
                );
            }
        }
    });
    on_cleanup(move || draft.client_secret.clear());

    request_providers(providers, loading, load_error, page_owner);

    let open_register = move |_| {
        draft.clear();
        submit_attempted.set(false);
        submit_error.set(None);
        editor.open(EDITOR_REGISTER, None);
    };
    let close_dialog = UnsyncCallback::new(move |_| {
        if !registration_pending.get_untracked() {
            draft.clear();
            submit_attempted.set(false);
            submit_error.set(None);
            editor.close();
        }
    });
    let retry = move |_| request_providers(providers, loading, load_error, page_owner);

    let form_disabled = Signal::derive(move || {
        registration_pending.get()
            || write_lock.get()
            || (is_edit_mode.get() && (edit_loading.get() || edit_version.get().is_none()))
    });
    let group_mapping_active = Signal::derive(move || match draft.protocol.get() {
        SsoProtocol::Oidc => !draft.group_claim_path.get().is_empty(),
        SsoProtocol::Saml => !draft.group_attribute.get().is_empty(),
    });
    let clearing_existing_group_mapping = Signal::derive(move || {
        will_clear_existing_group_mapping(
            is_edit_mode.get(),
            original_had_group_mapping.get(),
            group_mapping_active.get(),
        )
    });

    let submit = move |_| {
        if registration_pending.get_untracked() || write_lock.get_untracked() {
            return;
        }
        let expected_version = match panel_mode.get_untracked() {
            Some(PanelMode::Register) => None,
            Some(PanelMode::Edit(_)) => {
                let Some(version) = edit_version.get_untracked() else {
                    return;
                };
                Some(version)
            }
            Some(PanelMode::SpMetadata(_)) | None => return,
        };
        submit_attempted.set(true);
        submit_error.set(None);
        draft.client_secret.validate();
        if !draft_valid(draft) {
            draft.client_secret.clear();
            return;
        }
        let is_update = expected_version.is_some();
        let Ok(request) = build_provider_request(draft.snapshot(), expected_version) else {
            return;
        };
        dispatch_save(
            request,
            is_update,
            providers,
            editor,
            draft,
            submit_attempted,
            registration_pending,
            submit_error,
            page_owner,
            form_generation,
            loading,
            load_error,
        );
    };

    view! {
        <DetailPanelLayout open=dialog_open>
        <DetailPanelMain>
        <PageShell width=PageWidth::Content>
            <PageHeader
                heading_id="admin-identity-providers-title"
                title=move || t_string!(i18n, admin.identity_providers_title).to_owned()
                description=move || t_string!(i18n, admin.identity_providers_intro).to_owned()
            />
            <div class="ob-page-primary-action">
                <Button
                    id="identity-provider-add"
                    variant=ButtonVariant::Primary
                    size=ButtonSize::Large
                    on_activate=open_register
                >
                    {move || t!(i18n, admin.identity_providers_add)}
                </Button>
            </div>
            <PageSection
                heading_id="identity-providers-registered-title"
                title=move || t_string!(i18n, admin.identity_providers_registered).to_owned()
                description=move || t_string!(i18n, admin.identity_providers_environment_note).to_owned()
            >
                <Show when=move || removal_error.get() == Some(RemovalError::SessionNotFresh)>
                    <Notice tone=NoticeTone::Caution>
                        {move || t!(i18n, admin.identity_providers_session_not_fresh)}
                    </Notice>
                </Show>
                <Show when=move || removal_error.get() == Some(RemovalError::Failed)>
                    <Notice tone=NoticeTone::Error>
                        {move || t!(i18n, admin.identity_providers_remove_error)}
                    </Notice>
                </Show>
                <Show when=move || loading.get()>
                    <div class="ob-loading" role="status">
                        <IconView icon=Icon::LoaderCircle size=IconSize::Navigation />
                        <span>{move || t!(i18n, common.loading)}</span>
                    </div>
                </Show>
                <Show when=move || load_error.get()>
                    <Notice tone=NoticeTone::Error>
                        <span>{move || t!(i18n, admin.identity_providers_load_error)}</span>
                        <Button
                            variant=ButtonVariant::Ghost
                            size=ButtonSize::Small
                            on_activate=retry
                        >
                            {move || t!(i18n, common.retry)}
                        </Button>
                    </Notice>
                </Show>
                <Show when=move || {
                    !loading.get() && !load_error.get() && providers.get().is_empty()
                }>
                    <PageEmpty>{move || t!(i18n, admin.identity_providers_empty)}</PageEmpty>
                </Show>
                <Show when=move || !providers.get().is_empty()>
                    <PageRows>
                        <For
                            each=move || providers.get()
                            key=|provider| provider.provider_id.clone()
                            children=move |provider| {
                                let provider_id = provider.provider_id.clone();
                                let is_saml = provider.protocol == SsoProtocol::Saml;
                                let sp_open_id = provider_id.clone();
                                let sp_label_id = provider_id.clone();
                                let edit_open_id = provider_id.clone();
                                let edit_label_id = provider_id.clone();
                                let remove_id = provider_id.clone();
                                let pending_id = provider_id.clone();
                                let label_id = provider_id.clone();
                                let lock_id = provider_id.clone();
                                let row_lock = crate::configuration_writes::resource_lock(
                                    crate::configuration_writes::ConfigurationKind::IdentityProviders,
                                    move || lock_id.clone());
                                let description = provider_description(&provider);
                                let open_sp = move |_| {
                                    editor.open(EDITOR_SP_METADATA, Some(sp_open_id.clone()));
                                };
                                let open_edit = move |_| {
                                    editor.open(EDITOR_EDIT, Some(edit_open_id.clone()));
                                };
                                let remove = move |_| {
                                    dispatch_removal(
                                        remove_id.clone(),
                                        providers,
                                        panel_mode,
                                        editor,
                                        removing,
                                        removal_error,
                                        page_owner,
                                        loading,
                                        load_error,
                                    );
                                };
                                view! {
                                    <div class="ob-identity-provider-row">
                                        <span class="ob-item-media">
                                            <IconView icon=Icon::Landmark size=IconSize::Navigation />
                                        </span>
                                        <span class="ob-identity-provider-copy">
                                            <strong>{provider_id}</strong>
                                            <span>{description}</span>
                                        </span>
                                        <div class="ob-person-actions">
                                            {is_saml.then(|| view! {
                                                <Button
                                                    aria_label=move || t_string!(
                                                        i18n,
                                                        admin.identity_providers_sp_metadata_label,
                                                        provider = sp_label_id.clone(),
                                                    ).to_owned()
                                                    variant=ButtonVariant::Ghost
                                                    size=ButtonSize::Small
                                                    disabled=Signal::derive(move || removing.get().is_some())
                                                    on_activate=open_sp
                                                >
                                                    <IconView icon=Icon::FileText size=IconSize::Inline />
                                                    {move || t!(i18n, admin.identity_providers_sp_metadata)}
                                                </Button>
                                            })}
                                            <Button
                                                aria_label=move || t_string!(
                                                    i18n,
                                                    admin.identity_providers_edit_label,
                                                    provider = edit_label_id.clone(),
                                                ).to_owned()
                                                variant=ButtonVariant::Ghost
                                                size=ButtonSize::Small
                                                disabled=Signal::derive(move || removing.get().is_some() || row_lock.get())
                                                on_activate=open_edit
                                            >
                                                <IconView icon=Icon::Pencil size=IconSize::Inline />
                                                {move || t!(i18n, admin.identity_providers_edit)}
                                            </Button>
                                            <Button
                                                aria_label=move || t_string!(
                                                    i18n,
                                                    admin.identity_providers_remove_label,
                                                    provider = label_id.clone(),
                                                ).to_owned()
                                                variant=ButtonVariant::DangerText
                                                size=ButtonSize::Small
                                                loading=Signal::derive(move || {
                                                    removing.get().as_deref() == Some(pending_id.as_str())
                                                })
                                                disabled=Signal::derive(move || removing.get().is_some() || row_lock.get())
                                                on_activate=remove
                                            >
                                                <IconView icon=Icon::Trash2 size=IconSize::Inline />
                                                {move || t!(i18n, admin.identity_providers_remove)}
                                            </Button>
                                        </div>
                                    </div>
                                }
                            }
                        />
                    </PageRows>
                </Show>
            </PageSection>
        </PageShell>
        </DetailPanelMain>
        <DetailPanel id="identity-provider-dialog" open=dialog_open on_close=close_dialog
                return_focus_id="identity-provider-add"
                title=move || match panel_mode.get() {
                    Some(PanelMode::Edit(_)) => {
                        t_string!(i18n, admin.identity_providers_edit_title).to_owned()
                    }
                    Some(PanelMode::SpMetadata(_)) => {
                        t_string!(i18n, admin.identity_providers_sp_metadata_title).to_owned()
                    }
                    _ => t_string!(i18n, admin.identity_providers_dialog_title).to_owned(),
                }
            >
                <Show when=move || is_sp_metadata_mode.get()>
                    <p class="ob-page-intro">{move || t!(i18n, admin.identity_providers_sp_metadata_intro)}</p>
                    <div class="ob-library-form">
                        <Show when=move || sp_metadata_loading.get()>
                            <div class="ob-loading" role="status">
                                <IconView icon=Icon::LoaderCircle size=IconSize::Navigation />
                                <span>{move || t!(i18n, common.loading)}</span>
                            </div>
                        </Show>
                        <Show when=move || sp_metadata_error.get().is_some()>
                            <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                <span>{move || match sp_metadata_error.get() {
                                    Some(EditLoadError::NotFound) => {
                                        t_string!(i18n, admin.identity_providers_edit_not_found).to_owned()
                                    }
                                    _ => {
                                        t_string!(i18n, admin.identity_providers_sp_metadata_load_error).to_owned()
                                    }
                                }}</span>
                                <Button
                                    variant=ButtonVariant::Ghost
                                    size=ButtonSize::Small
                                    on_activate=move |_| {
                                        if let Some(PanelMode::SpMetadata(id)) = panel_mode.get_untracked() {
                                            reload_sp_metadata(id);
                                        }
                                    }
                                >
                                    {move || t!(i18n, common.retry)}
                                </Button>
                            </Notice>
                        </Show>
                        <Show when=move || sp_metadata.get().is_some()>
                            <div class="ob-identity-provider-fields">
                                <Field
                                    control_id="identity-provider-sp-metadata-xml"
                                    label=move || t_string!(i18n, admin.identity_providers_sp_metadata_xml).to_owned()
                                >
                                    <textarea
                                        id="identity-provider-sp-metadata-xml"
                                        class="ob-textarea"
                                        readonly
                                        prop:value=move || sp_metadata.get().unwrap_or_default()
                                    />
                                </Field>
                            </div>
                            <Show when=move || sp_download_error.get()>
                                <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                    {move || t!(i18n, admin.identity_providers_sp_metadata_download_error)}
                                </Notice>
                            </Show>
                        </Show>
                    </div>
                    <div class="ob-library-form-actions">
                        {move || sp_metadata.get().map(|xml| view! { <CopyButton text=xml /> })}
                        <Show when=move || sp_metadata.get().is_some()>
                            <Button
                                id="identity-provider-sp-metadata-download"
                                variant=ButtonVariant::Chip
                                size=ButtonSize::Small
                                on_activate=move |_| {
                                    sp_download_error.set(false);
                                    let Some(PanelMode::SpMetadata(provider_id)) = panel_mode.get_untracked() else {
                                        return;
                                    };
                                    let Some(xml) = sp_metadata.get_untracked() else {
                                        return;
                                    };
                                    if trigger_saml_sp_metadata_download(&provider_id, &xml).is_err() {
                                        sp_download_error.set(true);
                                    }
                                }
                            >
                                {move || t!(i18n, admin.identity_providers_sp_metadata_download)}
                            </Button>
                        </Show>
                        <Button
                            variant=ButtonVariant::Ghost
                            on_activate=move |_| close_dialog.run(())
                        >
                            {move || t!(i18n, common.close)}
                        </Button>
                    </div>
                </Show>

                <Show when=move || !is_sp_metadata_mode.get()>
                    <p class="ob-page-intro">
                        {move || if is_edit_mode.get() {
                            t_string!(i18n, admin.identity_providers_edit_intro).to_owned()
                        } else {
                            t_string!(i18n, admin.identity_providers_dialog_intro).to_owned()
                        }}
                    </p>
                    <div class="ob-library-form">
                        <Show when=move || is_edit_mode.get() && edit_loading.get()>
                            <div class="ob-loading" role="status">
                                <IconView icon=Icon::LoaderCircle size=IconSize::Navigation />
                                <span>{move || t!(i18n, common.loading)}</span>
                            </div>
                        </Show>
                        <Show when=move || is_edit_mode.get() && edit_load_error.get().is_some()>
                            <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                <span>{move || match edit_load_error.get() {
                                    Some(EditLoadError::NotFound) => {
                                        t_string!(i18n, admin.identity_providers_edit_not_found).to_owned()
                                    }
                                    _ => {
                                        t_string!(i18n, admin.identity_providers_edit_load_error).to_owned()
                                    }
                                }}</span>
                                <Button
                                    variant=ButtonVariant::Ghost
                                    size=ButtonSize::Small
                                    on_activate=move |_| {
                                        if let Some(PanelMode::Edit(id)) = panel_mode.get_untracked() {
                                            reload_edit(id);
                                        }
                                    }
                                >
                                    {move || t!(i18n, common.retry)}
                                </Button>
                            </Notice>
                        </Show>
                        <Show when=move || is_edit_mode.get() && edit_version.get().is_some()>
                            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                {move || t!(i18n, admin.identity_providers_edit_rotation_notice)}
                            </Notice>
                        </Show>

                        <div class="ob-identity-provider-protocols" role="group" aria-label=move || {
                            t_string!(i18n, admin.identity_providers_protocol).to_owned()
                        }>
                            <Button
                                id="identity-provider-protocol-saml"
                                size=ButtonSize::Small
                                selected=Signal::derive(move || draft.protocol.get() == SsoProtocol::Saml)
                                disabled=Signal::derive(move || is_edit_mode.get() || form_disabled.get())
                                on_activate=move |_| {
                                    if is_edit_mode.get_untracked() {
                                        return;
                                    }
                                    draft.client_secret.clear();
                                    draft.group_normalization.set(GroupNormalizationChoice::Exact);
                                    draft.protocol.set(SsoProtocol::Saml);
                                    submit_attempted.set(false);
                                    submit_error.set(None);
                                }
                            >"SAML"</Button>
                            <Button
                                id="identity-provider-protocol-oidc"
                                size=ButtonSize::Small
                                selected=Signal::derive(move || draft.protocol.get() == SsoProtocol::Oidc)
                                disabled=Signal::derive(move || is_edit_mode.get() || form_disabled.get())
                                on_activate=move |_| {
                                    if is_edit_mode.get_untracked() {
                                        return;
                                    }
                                    draft.client_secret.clear();
                                    draft.group_normalization.set(GroupNormalizationChoice::Exact);
                                    draft.protocol.set(SsoProtocol::Oidc);
                                    submit_attempted.set(false);
                                    submit_error.set(None);
                                }
                            >"OIDC"</Button>
                        </div>

                        <div class="ob-identity-provider-fields">
                            <Field
                                control_id="identity-provider-id"
                                label=move || t_string!(i18n, admin.identity_providers_name).to_owned()
                                description=move || t_string!(i18n, admin.identity_providers_name_help).to_owned()
                                error=move || t_string!(i18n, admin.identity_providers_name_error).to_owned()
                                invalid=Signal::derive(move || {
                                    submit_attempted.get()
                                        && !field_valid(DraftField::ProviderId, draft)
                                })
                                disabled=Signal::derive(move || is_edit_mode.get() || form_disabled.get())
                            >
                                <Input
                                    value=draft.provider_id
                                    placeholder="acme-okta"
                                />
                            </Field>
                            <Field
                                control_id="identity-provider-domain"
                                label=move || t_string!(i18n, admin.identity_providers_domain).to_owned()
                                description=move || t_string!(i18n, admin.identity_providers_domain_help).to_owned()
                                error=move || t_string!(i18n, admin.identity_providers_domain_error).to_owned()
                                invalid=Signal::derive(move || {
                                    submit_attempted.get() && !field_valid(DraftField::Domain, draft)
                                })
                                disabled=form_disabled
                            >
                                <Input value=draft.domain placeholder="acme.com" />
                            </Field>
                            <Field
                                control_id="identity-provider-issuer"
                                label=move || t_string!(i18n, admin.identity_providers_issuer).to_owned()
                                error=move || t_string!(i18n, admin.identity_providers_issuer_error).to_owned()
                                invalid=Signal::derive(move || {
                                    submit_attempted.get() && !field_valid(DraftField::Issuer, draft)
                                })
                                disabled=form_disabled
                            >
                                <Input
                                    value=draft.issuer
                                    input_type=InputType::Url
                                    placeholder="https://acme.okta.com"
                                />
                            </Field>

                            <Show when=move || draft.protocol.get() == SsoProtocol::Saml>
                                <Field
                                    control_id="identity-provider-entry-point"
                                    label=move || t_string!(i18n, admin.identity_providers_entry_point).to_owned()
                                    error=move || t_string!(i18n, admin.identity_providers_entry_point_error).to_owned()
                                    invalid=Signal::derive(move || {
                                        submit_attempted.get()
                                            && !field_valid(DraftField::EntryPoint, draft)
                                    })
                                    disabled=form_disabled
                                >
                                    <Input
                                        value=draft.entry_point
                                        input_type=InputType::Url
                                        placeholder="https://acme.okta.com/app/example/sso/saml"
                                    />
                                </Field>
                                <Field
                                    control_id="identity-provider-metadata"
                                    label=move || t_string!(i18n, admin.identity_providers_metadata).to_owned()
                                    description=move || t_string!(i18n, admin.identity_providers_metadata_help).to_owned()
                                    error=move || t_string!(i18n, admin.identity_providers_metadata_error).to_owned()
                                    invalid=Signal::derive(move || {
                                        submit_attempted.get()
                                            && !field_valid(DraftField::Metadata, draft)
                                    })
                                    disabled=form_disabled
                                >
                                    <Textarea
                                        value=draft.metadata
                                        placeholder="<EntityDescriptor ...>"
                                    />
                                </Field>
                                <Field
                                    control_id="identity-provider-email-attribute"
                                    label=move || t_string!(i18n, admin.identity_providers_email_attribute).to_owned()
                                    description=move || t_string!(i18n, admin.identity_providers_email_attribute_help).to_owned()
                                    error=move || t_string!(i18n, admin.identity_providers_email_attribute_error).to_owned()
                                    invalid=Signal::derive(move || {
                                        submit_attempted.get()
                                            && !field_valid(DraftField::EmailAttribute, draft)
                                    })
                                    disabled=form_disabled
                                >
                                    <Input value=draft.email_attribute placeholder="email" />
                                </Field>
                                <Field
                                    control_id="identity-provider-group-attribute"
                                    label=move || t_string!(i18n, admin.identity_providers_group_attribute).to_owned()
                                    description=move || t_string!(i18n, admin.identity_providers_group_attribute_help).to_owned()
                                    error=move || t_string!(i18n, admin.identity_providers_group_attribute_error).to_owned()
                                    invalid=Signal::derive(move || {
                                        submit_attempted.get()
                                            && !field_valid(DraftField::GroupAttribute, draft)
                                    })
                                    disabled=form_disabled
                                >
                                    <Input value=draft.group_attribute placeholder="groups" />
                                </Field>
                            </Show>

                            <Show when=move || draft.protocol.get() == SsoProtocol::Oidc>
                                <Field
                                    control_id="identity-provider-client-id"
                                    label=move || t_string!(i18n, admin.identity_providers_client_id).to_owned()
                                    error=move || t_string!(i18n, admin.identity_providers_client_id_error).to_owned()
                                    invalid=Signal::derive(move || {
                                        submit_attempted.get()
                                            && !field_valid(DraftField::ClientId, draft)
                                    })
                                    disabled=form_disabled
                                >
                                    <Input value=draft.client_id />
                                </Field>
                                <Field
                                    control_id="identity-provider-client-secret"
                                    label=move || t_string!(i18n, admin.identity_providers_client_secret).to_owned()
                                    description=move || t_string!(i18n, common.secret_entry_help).to_owned()
                                    error=move || t_string!(i18n, admin.identity_providers_client_secret_error).to_owned()
                                    invalid=Signal::derive(move || {
                                        submit_attempted.get()
                                            && !field_valid(DraftField::ClientSecret, draft)
                                    })
                                    disabled=form_disabled
                                >
                                    <SecretInput controller=draft.client_secret />
                                </Field>
                                <Field
                                    control_id="identity-provider-group-claim-path"
                                    label=move || t_string!(i18n, admin.identity_providers_group_claim_path).to_owned()
                                    description=move || t_string!(i18n, admin.identity_providers_group_claim_path_help).to_owned()
                                    error=move || t_string!(i18n, admin.identity_providers_group_claim_path_error).to_owned()
                                    invalid=Signal::derive(move || {
                                        submit_attempted.get()
                                            && !field_valid(DraftField::GroupClaimPath, draft)
                                    })
                                    disabled=form_disabled
                                >
                                    <Input
                                        value=draft.group_claim_path
                                        placeholder="groups"
                                    />
                                </Field>
                            </Show>

                            <Show when=move || group_mapping_active.get()>
                                <div class="ob-identity-provider-protocols" role="group" aria-label=move || {
                                    t_string!(i18n, admin.identity_providers_group_normalization).to_owned()
                                }>
                                    <Button
                                        id="identity-provider-norm-exact"
                                        size=ButtonSize::Small
                                        selected=Signal::derive(move || {
                                            draft.group_normalization.get() == GroupNormalizationChoice::Exact
                                        })
                                        disabled=form_disabled
                                        on_activate=move |_| {
                                            draft.group_normalization.set(GroupNormalizationChoice::Exact);
                                        }
                                    >
                                        {move || t!(i18n, admin.identity_providers_group_normalization_exact)}
                                    </Button>
                                    <Button
                                        id="identity-provider-norm-trim-lowercase"
                                        size=ButtonSize::Small
                                        selected=Signal::derive(move || {
                                            draft.group_normalization.get()
                                                == GroupNormalizationChoice::TrimLowercase
                                        })
                                        disabled=form_disabled
                                        on_activate=move |_| {
                                            draft
                                                .group_normalization
                                                .set(GroupNormalizationChoice::TrimLowercase);
                                        }
                                    >
                                        {move || t!(i18n, admin.identity_providers_group_normalization_trim_lowercase)}
                                    </Button>
                                </div>
                            </Show>
                        </div>

                        <Show when=move || clearing_existing_group_mapping.get()>
                            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                {move || t!(i18n, admin.identity_providers_clear_group_mapping_warning)}
                            </Notice>
                        </Show>
                        <Show when=move || {
                            submit_attempted.get() && !draft_valid(draft)
                        }>
                            <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                {move || if is_edit_mode.get() {
                                    t_string!(i18n, admin.identity_providers_edit_form_error).to_owned()
                                } else {
                                    t_string!(i18n, admin.identity_providers_form_error).to_owned()
                                }}
                            </Notice>
                        </Show>
                        <Show when=move || submit_error.get() == Some(SubmitError::Conflict)>
                            <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                <span>{move || t!(i18n, admin.identity_providers_conflict_error)}</span>
                                <Show when=move || is_edit_mode.get()>
                                    <Button
                                        id="identity-provider-reload-latest"
                                        variant=ButtonVariant::Ghost
                                        size=ButtonSize::Small
                                        on_activate=move |_| {
                                            if let Some(PanelMode::Edit(id)) = panel_mode.get_untracked() {
                                                request_providers(providers, loading, load_error, page_owner);
                                                reload_edit(id);
                                            }
                                        }
                                    >
                                        {move || t!(i18n, admin.identity_providers_reload_latest)}
                                    </Button>
                                </Show>
                            </Notice>
                        </Show>
                        <Show when=move || submit_error.get() == Some(SubmitError::NotFound)>
                            <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                {move || t!(i18n, admin.identity_providers_edit_not_found)}
                            </Notice>
                        </Show>
                        <Show when=move || submit_error.get() == Some(SubmitError::SessionNotFresh)>
                            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                {move || t!(i18n, admin.identity_providers_session_not_fresh)}
                            </Notice>
                        </Show>
                        <Show when=move || submit_error.get() == Some(SubmitError::Failed)>
                            <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                {move || if is_edit_mode.get() {
                                    t_string!(i18n, admin.identity_providers_update_error).to_owned()
                                } else {
                                    t_string!(i18n, admin.identity_providers_register_error).to_owned()
                                }}
                            </Notice>
                        </Show>
                    </div>
                    <div class="ob-library-form-actions">
                        <Button
                            variant=ButtonVariant::Ghost
                            disabled=registration_pending
                            on_activate=move |_| close_dialog.run(())
                        >
                            {move || t!(i18n, common.cancel)}
                        </Button>
                        <Button
                            id="identity-provider-submit"
                            variant=ButtonVariant::Primary
                            loading=registration_pending
                            disabled=form_disabled
                            on_activate=submit
                        >
                            {move || match (is_edit_mode.get(), registration_pending.get()) {
                                (true, true) => t_string!(i18n, admin.identity_providers_saving).to_owned(),
                                (true, false) => t_string!(i18n, admin.identity_providers_save).to_owned(),
                                (false, true) => t_string!(i18n, admin.identity_providers_adding).to_owned(),
                                (false, false) => t_string!(i18n, admin.identity_providers_submit).to_owned(),
                            }}
                        </Button>
                    </div>
                </Show>
        </DetailPanel>
        </DetailPanelLayout>
    }
}

fn request_providers(
    providers: RwSignal<Vec<RegisteredIdentityProvider>>,
    loading: RwSignal<bool>,
    error: RwSignal<bool>,
    page_owner: StoredValue<Option<Owner>>,
) {
    if loading.get_untracked() {
        return;
    }
    loading.set(true);
    error.set(false);
    #[cfg(target_arch = "wasm32")]
    {
        let start_worker = move || {
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                match load_identity_providers().await {
                    Ok(loaded) => providers.set(loaded),
                    Err(_) => error.set(true),
                }
                loading.set(false);
            });
        };
        match page_owner.get_value() {
            Some(owner) => owner.with(start_worker),
            None => start_worker(),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (providers, page_owner);
        loading.set(false);
        error.set(true);
    }
}

#[allow(clippy::too_many_arguments)]
fn request_edit_context(
    provider_id: String,
    generation: u64,
    form_generation: RwSignal<u64>,
    draft: DraftSignals,
    edit_loading: RwSignal<bool>,
    edit_load_error: RwSignal<Option<EditLoadError>>,
    edit_version: RwSignal<Option<String>>,
    original_had_group_mapping: RwSignal<bool>,
    providers: RwSignal<Vec<RegisteredIdentityProvider>>,
    list_loading: RwSignal<bool>,
    list_error: RwSignal<bool>,
    page_owner: StoredValue<Option<Owner>>,
) {
    edit_loading.set(true);
    edit_load_error.set(None);
    #[cfg(target_arch = "wasm32")]
    {
        let start_worker = move || {
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let outcome = load_identity_provider_edit_context(&provider_id).await;
                if form_generation.get_untracked() != generation {
                    return;
                }
                match outcome {
                    Ok(context) => {
                        original_had_group_mapping.set(context_has_group_mapping(&context));
                        edit_version.set(Some(context.version.clone()));
                        draft.hydrate_from_edit_context(&context);
                    }
                    Err(ApiError::NotFound) => {
                        edit_load_error.set(Some(EditLoadError::NotFound));
                        request_providers(providers, list_loading, list_error, page_owner);
                    }
                    Err(_) => {
                        edit_load_error.set(Some(EditLoadError::Failed));
                    }
                }
                edit_loading.set(false);
            });
        };
        match page_owner.get_value() {
            Some(owner) => owner.with(start_worker),
            None => start_worker(),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            provider_id,
            generation,
            form_generation,
            draft,
            edit_version,
            original_had_group_mapping,
            providers,
            list_loading,
            list_error,
            page_owner,
        );
        edit_loading.set(false);
        edit_load_error.set(Some(EditLoadError::Failed));
    }
}

fn request_sp_metadata(
    provider_id: String,
    generation: u64,
    form_generation: RwSignal<u64>,
    sp_metadata: RwSignal<Option<String>>,
    sp_metadata_loading: RwSignal<bool>,
    sp_metadata_error: RwSignal<Option<EditLoadError>>,
    page_owner: StoredValue<Option<Owner>>,
) {
    sp_metadata_loading.set(true);
    sp_metadata_error.set(None);
    #[cfg(target_arch = "wasm32")]
    {
        let start_worker = move || {
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let outcome = load_saml_sp_metadata(&provider_id).await;
                if form_generation.get_untracked() != generation {
                    return;
                }
                match outcome {
                    Ok(xml) => sp_metadata.set(Some(xml)),
                    Err(ApiError::NotFound) => {
                        sp_metadata_error.set(Some(EditLoadError::NotFound));
                    }
                    Err(_) => {
                        sp_metadata_error.set(Some(EditLoadError::Failed));
                    }
                }
                sp_metadata_loading.set(false);
            });
        };
        match page_owner.get_value() {
            Some(owner) => owner.with(start_worker),
            None => start_worker(),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            provider_id,
            generation,
            form_generation,
            sp_metadata,
            page_owner,
        );
        sp_metadata_loading.set(false);
        sp_metadata_error.set(Some(EditLoadError::Failed));
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_save(
    request: RegisterIdentityProviderRequest,
    is_update: bool,
    providers: RwSignal<Vec<RegisteredIdentityProvider>>,
    editor: EditorLocation,
    draft: DraftSignals,
    submit_attempted: RwSignal<bool>,
    pending: RwSignal<bool>,
    submit_error: RwSignal<Option<SubmitError>>,
    page_owner: StoredValue<Option<Owner>>,
    form_generation: RwSignal<u64>,
    list_loading: RwSignal<bool>,
    list_error: RwSignal<bool>,
) {
    if pending.get_untracked() {
        return;
    }
    pending.set(true);
    submit_error.set(None);
    // The DOM-owned secret has been consumed; its empty field is not a failed preflight.
    submit_attempted.set(false);
    let generation = form_generation.get_untracked();
    #[cfg(target_arch = "wasm32")]
    {
        let writes = expect_context::<crate::configuration_writes::ConfigurationWrites>();
        let provider_id = request.provider_id().to_owned();
        let start_worker = move || {
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let outcome = if is_update {
                    update_identity_provider(request).await
                } else {
                    register_identity_provider(request).await
                };
                match outcome {
                    Ok(_) => {
                        if form_generation.get_untracked() == generation {
                            draft.clear();
                            submit_attempted.set(false);
                            editor.close();
                        }
                        request_providers(providers, list_loading, list_error, page_owner);
                    }
                    Err(error) if form_generation.get_untracked() == generation => match error {
                        ApiError::Conflict => submit_error.set(Some(SubmitError::Conflict)),
                        ApiError::NotFound => {
                            submit_error.set(Some(SubmitError::NotFound));
                            request_providers(providers, list_loading, list_error, page_owner);
                        }
                        ApiError::LocalConfirmationRequired => {
                            submit_error.set(Some(SubmitError::SessionNotFresh));
                        }
                        _ => {
                            if !writes.locked(
                                crate::configuration_writes::ConfigurationKind::IdentityProviders,
                                &provider_id,
                            ) {
                                submit_error.set(Some(SubmitError::Failed));
                            }
                        }
                    },
                    Err(_) => {}
                }
                pending.set(false);
            });
        };
        match page_owner.get_value() {
            Some(owner) => owner.with(start_worker),
            None => start_worker(),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            request,
            is_update,
            providers,
            editor,
            draft,
            submit_attempted,
            page_owner,
            form_generation,
            generation,
            list_loading,
            list_error,
        );
        pending.set(false);
        submit_error.set(Some(SubmitError::Failed));
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_removal(
    provider_id: String,
    providers: RwSignal<Vec<RegisteredIdentityProvider>>,
    panel_mode: Memo<Option<PanelMode>>,
    editor: EditorLocation,
    removing: RwSignal<Option<String>>,
    error: RwSignal<Option<RemovalError>>,
    page_owner: StoredValue<Option<Owner>>,
    list_loading: RwSignal<bool>,
    list_error: RwSignal<bool>,
) {
    if removing.get_untracked().is_some() {
        return;
    }
    removing.set(Some(provider_id.clone()));
    error.set(None);
    #[cfg(target_arch = "wasm32")]
    {
        let writes = expect_context::<crate::configuration_writes::ConfigurationWrites>();
        let start_worker = move || {
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                match remove_identity_provider(&provider_id).await {
                    Ok(()) => {
                        if panel_mode
                            .get_untracked()
                            .as_ref()
                            .and_then(PanelMode::target_id)
                            == Some(provider_id.as_str())
                        {
                            editor.close();
                        }
                        providers.update(|providers| {
                            providers.retain(|provider| provider.provider_id != provider_id);
                        });
                        list_loading.set(true);
                        list_error.set(false);
                        match load_identity_providers().await {
                            Ok(loaded) => providers.set(loaded),
                            Err(_) => list_error.set(true),
                        }
                        list_loading.set(false);
                    }
                    Err(ApiError::LocalConfirmationRequired) => {
                        error.set(Some(RemovalError::SessionNotFresh));
                    }
                    Err(_) => {
                        if !writes.locked(
                            crate::configuration_writes::ConfigurationKind::IdentityProviders,
                            &provider_id,
                        ) {
                            error.set(Some(RemovalError::Failed));
                        }
                    }
                }
                removing.set(None);
            });
        };
        match page_owner.get_value() {
            Some(owner) => owner.with(start_worker),
            None => start_worker(),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            provider_id,
            providers,
            panel_mode,
            editor,
            page_owner,
            list_loading,
            list_error,
        );
        removing.set(None);
        error.set(Some(RemovalError::Failed));
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn saml_sp_metadata_filename(provider_id: &str) -> Option<String> {
    valid_identity_provider_id(provider_id).then(|| format!("saml-sp-{provider_id}.xml"))
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn trigger_saml_sp_metadata_download(provider_id: &str, xml: &str) -> Result<(), ()> {
    use wasm_bindgen::{JsCast as _, closure::Closure};

    let filename = saml_sp_metadata_filename(provider_id).ok_or(())?;
    let parts = js_sys::Array::new();
    parts.push(&js_sys::Uint8Array::from(xml.as_bytes()));
    let options = web_sys::BlobPropertyBag::new();
    options.set_type("application/samlmetadata+xml;charset=utf-8");
    let blob =
        web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &options).map_err(|_| ())?;
    let url = web_sys::Url::create_object_url_with_blob(&blob).map_err(|_| ())?;
    let window = web_sys::window().ok_or(())?;
    let document = window.document().ok_or(())?;
    let anchor = document.create_element("a").map_err(|_| ())?;
    anchor.set_attribute("href", &url).map_err(|_| ())?;
    anchor
        .set_attribute("download", &filename)
        .map_err(|_| ())?;
    anchor.set_attribute("rel", "external").map_err(|_| ())?;
    let html_anchor = anchor.dyn_into::<web_sys::HtmlElement>().map_err(|_| ())?;
    html_anchor.click();
    // Defer URL revocation so Safari/Firefox finish initiating the XML download.
    let revoke_url = url;
    let callback = Closure::once_into_js(move || {
        let _ = web_sys::Url::revoke_object_url(&revoke_url);
    });
    let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(
        callback.as_ref().unchecked_ref(),
        10_000,
    );
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn trigger_saml_sp_metadata_download(_provider_id: &str, _xml: &str) -> Result<(), ()> {
    Err(())
}

#[cfg(any(target_arch = "wasm32", test))]
fn context_has_group_mapping(context: &IdentityProviderEditContext) -> bool {
    context
        .oidc
        .as_ref()
        .is_some_and(|oidc| oidc.group_claim_path.is_some())
        || context
            .saml
            .as_ref()
            .is_some_and(|saml| saml.group_attribute.is_some())
}

fn will_clear_existing_group_mapping(
    is_edit: bool,
    originally_had_group_mapping: bool,
    currently_has_group_mapping: bool,
) -> bool {
    is_edit && originally_had_group_mapping && !currently_has_group_mapping
}

fn provider_description(provider: &RegisteredIdentityProvider) -> String {
    format!(
        "{} · {} · {}",
        match provider.protocol {
            SsoProtocol::Saml => "SAML",
            SsoProtocol::Oidc => "OIDC",
        },
        provider.domain,
        provider.issuer,
    )
}

fn build_provider_request(
    draft: RegistrationDraft,
    expected_version: Option<String>,
) -> Result<RegisterIdentityProviderRequest, DraftField> {
    if !valid_identity_provider_id(&draft.provider_id) {
        return Err(DraftField::ProviderId);
    }
    canonical_identity_provider_domains(&draft.domain).map_err(|_| DraftField::Domain)?;
    if !valid_issuer(draft.protocol, &draft.issuer) {
        return Err(DraftField::Issuer);
    }
    if let Some(version) = &expected_version
        && (version.trim().is_empty()
            || version.len() > MAX_IDENTITY_PROVIDER_VERSION_BYTES
            || version.chars().any(char::is_control))
    {
        return Err(DraftField::ExpectedVersion);
    }
    let request = match draft.protocol {
        SsoProtocol::Saml => {
            if !valid_https_url(&draft.entry_point) {
                return Err(DraftField::EntryPoint);
            }
            if draft.metadata.is_empty()
                || draft.metadata.len() > MAX_IDENTITY_PROVIDER_METADATA_BYTES
            {
                return Err(DraftField::Metadata);
            }
            let email_attribute = optional_attribute(&draft.email_attribute)
                .map_err(|()| DraftField::EmailAttribute)?;
            let group_attribute = optional_attribute(&draft.group_attribute)
                .map_err(|()| DraftField::GroupAttribute)?;
            let group_normalization = group_attribute
                .as_ref()
                .map(|_| draft.group_normalization.as_str().to_owned());
            RegisterIdentityProviderRequest::saml(
                draft.provider_id,
                draft.domain,
                draft.issuer,
                draft.entry_point,
                draft.metadata,
            )
            .with_saml_attributes(
                email_attribute,
                group_attribute,
                group_normalization,
            )
        }
        SsoProtocol::Oidc => {
            if !valid_bounded_text(&draft.client_id, MAX_IDENTITY_PROVIDER_CLIENT_ID_BYTES) {
                return Err(DraftField::ClientId);
            }
            if !valid_bounded_text(
                &draft.client_secret,
                MAX_IDENTITY_PROVIDER_CLIENT_SECRET_BYTES,
            ) {
                return Err(DraftField::ClientSecret);
            }
            let group_claim_path = optional_group_claim_path(&draft.group_claim_path)
                .map_err(|()| DraftField::GroupClaimPath)?;
            let group_normalization = group_claim_path
                .as_ref()
                .map(|_| draft.group_normalization.as_str().to_owned());
            RegisterIdentityProviderRequest::oidc_with_zeroizing_secret(
                draft.provider_id,
                draft.domain,
                draft.issuer,
                draft.client_id,
                draft.client_secret,
            )
            .with_oidc_group_mapping(group_claim_path, group_normalization)
        }
    };
    Ok(match expected_version {
        Some(version) => request.with_expected_version(version),
        None => request,
    })
}

fn optional_attribute(raw: &str) -> Result<Option<String>, ()> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.trim().is_empty() || !valid_bounded_text(raw, MAX_IDENTITY_PROVIDER_ATTRIBUTE_NAME_BYTES)
    {
        return Err(());
    }
    Ok(Some(raw.to_owned()))
}

fn optional_group_claim_path(raw: &str) -> Result<Option<String>, ()> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.trim() != raw || !valid_identity_provider_group_claim_path(raw) {
        return Err(());
    }
    Ok(Some(raw.to_owned()))
}

fn field_valid(field: DraftField, draft: DraftSignals) -> bool {
    match field {
        DraftField::ProviderId => valid_identity_provider_id(&draft.provider_id.get()),
        DraftField::Domain => canonical_identity_provider_domains(&draft.domain.get()).is_ok(),
        DraftField::Issuer => valid_issuer(draft.protocol.get(), &draft.issuer.get()),
        DraftField::EntryPoint => valid_https_url(&draft.entry_point.get()),
        DraftField::Metadata => {
            let value = draft.metadata.get();
            !value.is_empty() && value.len() <= MAX_IDENTITY_PROVIDER_METADATA_BYTES
        }
        DraftField::EmailAttribute => optional_attribute(&draft.email_attribute.get()).is_ok(),
        DraftField::GroupAttribute => optional_attribute(&draft.group_attribute.get()).is_ok(),
        DraftField::ClientId => valid_bounded_text(
            &draft.client_id.get(),
            MAX_IDENTITY_PROVIDER_CLIENT_ID_BYTES,
        ),
        DraftField::ClientSecret => draft.client_secret.status().get() == SecretInputStatus::Valid,
        DraftField::GroupClaimPath => {
            optional_group_claim_path(&draft.group_claim_path.get()).is_ok()
        }
        DraftField::ExpectedVersion => true,
    }
}

fn draft_valid(draft: DraftSignals) -> bool {
    let common = [
        DraftField::ProviderId,
        DraftField::Domain,
        DraftField::Issuer,
    ]
    .into_iter()
    .all(|field| field_valid(field, draft));
    common
        && match draft.protocol.get() {
            SsoProtocol::Saml => [
                DraftField::EntryPoint,
                DraftField::Metadata,
                DraftField::EmailAttribute,
                DraftField::GroupAttribute,
            ]
            .into_iter()
            .all(|field| field_valid(field, draft)),
            SsoProtocol::Oidc => [
                DraftField::ClientId,
                DraftField::ClientSecret,
                DraftField::GroupClaimPath,
            ]
            .into_iter()
            .all(|field| field_valid(field, draft)),
        }
}

fn valid_issuer(protocol: SsoProtocol, value: &str) -> bool {
    match protocol {
        SsoProtocol::Oidc => valid_oidc_issuer(value),
        SsoProtocol::Saml => valid_saml_entity_id(value),
    }
}

fn valid_oidc_issuer(value: &str) -> bool {
    if !valid_bounded_text(value, MAX_IDENTITY_PROVIDER_URL_BYTES) {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && !url.cannot_be_a_base()
        && url.host_str().is_some()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

fn valid_saml_entity_id(value: &str) -> bool {
    if !valid_bounded_text(value, MAX_SAML_ENTITY_ID_BYTES) {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if !matches!(url.scheme(), "urn" | "http" | "https") || url.fragment().is_some() {
        return false;
    }
    !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_some() && url.username().is_empty() && url.password().is_none()
}

fn valid_https_url(value: &str) -> bool {
    if !valid_bounded_text(value, MAX_IDENTITY_PROVIDER_URL_BYTES) {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn valid_bounded_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::identity_provider::{OidcEditContext, SamlEditContext};

    fn saml_draft() -> RegistrationDraft {
        RegistrationDraft {
            protocol: SsoProtocol::Saml,
            provider_id: "acme-saml".to_owned(),
            domain: "Second.Example, acme.example".to_owned(),
            issuer: "urn:acme:idp".to_owned(),
            entry_point: "https://idp.acme.example/sso".to_owned(),
            metadata: "<EntityDescriptor/>".to_owned(),
            email_attribute: String::new(),
            group_attribute: String::new(),
            client_id: String::new(),
            client_secret: zeroize::Zeroizing::new(String::new()),
            group_claim_path: String::new(),
            group_normalization: GroupNormalizationChoice::Exact,
        }
    }

    #[test]
    fn both_protocol_forms_build_exclusive_exact_requests() {
        let saml =
            serde_json::to_value(build_provider_request(saml_draft(), None).unwrap()).unwrap();
        assert!(saml.get("samlConfig").is_some());
        assert!(saml.get("oidcConfig").is_none());
        assert!(saml.get("expectedVersion").is_none());
        assert!(saml.pointer("/samlConfig/groupNormalization").is_none());

        let mut oidc = saml_draft();
        oidc.protocol = SsoProtocol::Oidc;
        oidc.issuer = "https://idp.acme.example/oauth2/default".to_owned();
        oidc.client_id = "client-id".to_owned();
        oidc.client_secret = zeroize::Zeroizing::new("secret".to_owned());
        oidc.group_normalization = GroupNormalizationChoice::TrimLowercase;
        let oidc = serde_json::to_value(build_provider_request(oidc, None).unwrap()).unwrap();
        assert!(oidc.get("oidcConfig").is_some());
        assert!(oidc.get("samlConfig").is_none());
        assert!(
            oidc.pointer("/oidcConfig/groupNormalization").is_none(),
            "normalization must be omitted when groupClaimPath is blank"
        );
        assert_eq!(
            oidc.pointer("/oidcConfig/discoveryEndpoint")
                .and_then(serde_json::Value::as_str),
            Some("https://idp.acme.example/oauth2/default/.well-known/openid-configuration")
        );
    }

    #[test]
    fn optional_mappings_and_cas_expected_version_serialize_exact_wire_shapes() {
        let mut saml = saml_draft();
        saml.email_attribute = "mail".to_owned();
        saml.group_attribute = "groups".to_owned();
        saml.group_normalization = GroupNormalizationChoice::TrimLowercase;
        let saml_json = serde_json::to_value(
            build_provider_request(
                saml,
                Some("019a7778-abcd-7abc-8abc-0123456789ab".to_owned()),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            saml_json["expectedVersion"],
            "019a7778-abcd-7abc-8abc-0123456789ab"
        );
        assert_eq!(saml_json["samlConfig"]["emailAttribute"], "mail");
        assert_eq!(saml_json["samlConfig"]["groupAttribute"], "groups");
        assert_eq!(
            saml_json["samlConfig"]["groupNormalization"],
            "trim_lowercase"
        );

        let mut oidc = saml_draft();
        oidc.protocol = SsoProtocol::Oidc;
        oidc.issuer = "https://idp.acme.example".to_owned();
        oidc.client_id = "client-1".to_owned();
        oidc.client_secret = zeroize::Zeroizing::new("secret-1".to_owned());
        oidc.group_claim_path = "resource_access.roles".to_owned();
        oidc.group_normalization = GroupNormalizationChoice::Exact;
        let oidc_json = serde_json::to_value(
            build_provider_request(
                oidc,
                Some("019a7778-abcd-7abc-8abc-0123456789ac".to_owned()),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            oidc_json["expectedVersion"],
            "019a7778-abcd-7abc-8abc-0123456789ac"
        );
        assert_eq!(
            oidc_json["oidcConfig"]["groupClaimPath"],
            "resource_access.roles"
        );
        assert_eq!(oidc_json["oidcConfig"]["groupNormalization"], "exact");
    }

    #[test]
    fn invalid_authority_and_mapping_inputs_fail_before_transport() {
        let mut draft = saml_draft();
        draft.provider_id = "Acme/SSO".to_owned();
        assert_eq!(
            build_provider_request(draft, None).err(),
            Some(DraftField::ProviderId)
        );

        let mut draft = saml_draft();
        draft.domain = "acme.example,ACME.EXAMPLE".to_owned();
        assert_eq!(
            build_provider_request(draft, None).err(),
            Some(DraftField::Domain)
        );

        let mut draft = saml_draft();
        draft.entry_point = "http://idp.acme.example/sso".to_owned();
        assert_eq!(
            build_provider_request(draft, None).err(),
            Some(DraftField::EntryPoint)
        );

        let mut draft = saml_draft();
        draft.email_attribute = "   ".to_owned();
        assert_eq!(
            build_provider_request(draft, None).err(),
            Some(DraftField::EmailAttribute)
        );

        let mut draft = saml_draft();
        draft.protocol = SsoProtocol::Oidc;
        draft.issuer = "https://user:secret@idp.acme.example?tenant=other".to_owned();
        draft.client_id = "client".to_owned();
        draft.client_secret = zeroize::Zeroizing::new("secret".to_owned());
        assert_eq!(
            build_provider_request(draft, None).err(),
            Some(DraftField::Issuer)
        );

        let mut draft = saml_draft();
        draft.protocol = SsoProtocol::Oidc;
        draft.issuer = "https://idp.acme.example".to_owned();
        draft.client_id = "client".to_owned();
        draft.client_secret = zeroize::Zeroizing::new("secret".to_owned());
        draft.group_claim_path = "a..b".to_owned();
        assert_eq!(
            build_provider_request(draft, None).err(),
            Some(DraftField::GroupClaimPath)
        );

        assert_eq!(
            build_provider_request(saml_draft(), Some("   ".to_owned())).err(),
            Some(DraftField::ExpectedVersion)
        );
    }

    #[test]
    fn sp_metadata_filename_and_clear_group_mapping_warning_are_exact() {
        assert_eq!(
            saml_sp_metadata_filename("acme-saml").as_deref(),
            Some("saml-sp-acme-saml.xml")
        );
        assert_eq!(saml_sp_metadata_filename("../escape"), None);
        assert_eq!(
            GroupNormalizationChoice::from_wire(Some("trim_lowercase")),
            GroupNormalizationChoice::TrimLowercase
        );
        assert_eq!(
            GroupNormalizationChoice::from_wire(Some("exact")),
            GroupNormalizationChoice::Exact
        );
        assert_eq!(
            GroupNormalizationChoice::from_wire(None),
            GroupNormalizationChoice::Exact
        );

        assert!(will_clear_existing_group_mapping(true, true, false));
        assert!(!will_clear_existing_group_mapping(true, true, true));
        assert!(!will_clear_existing_group_mapping(true, false, false));
        assert!(!will_clear_existing_group_mapping(false, true, false));

        let oidc_ctx = IdentityProviderEditContext {
            provider_id: "acme-oidc".to_owned(),
            protocol: SsoProtocol::Oidc,
            issuer: "https://idp.acme.example".to_owned(),
            domain: "acme.example".to_owned(),
            registered_by: None,
            version: "019a7778-abcd-7abc-8abc-0123456789ab".to_owned(),
            oidc: Some(OidcEditContext {
                client_id: "client".to_owned(),
                group_claim_path: Some("groups".to_owned()),
                group_normalization: Some("exact".to_owned()),
            }),
            saml: None,
        };
        assert!(context_has_group_mapping(&oidc_ctx));

        let saml_ctx = IdentityProviderEditContext {
            provider_id: "acme-saml".to_owned(),
            protocol: SsoProtocol::Saml,
            issuer: "urn:acme:idp".to_owned(),
            domain: "acme.example".to_owned(),
            registered_by: None,
            version: "019a7778-abcd-7abc-8abc-0123456789ac".to_owned(),
            oidc: None,
            saml: Some(SamlEditContext {
                entry_point: "https://idp.acme.example/sso".to_owned(),
                email_attribute: "email".to_owned(),
                group_attribute: None,
                group_normalization: None,
            }),
        };
        assert!(!context_has_group_mapping(&saml_ctx));
    }

    #[test]
    fn public_row_description_never_has_private_material() {
        let provider = RegisteredIdentityProvider {
            provider_id: "acme-saml".to_owned(),
            issuer: "urn:acme:idp".to_owned(),
            domain: "acme.example".to_owned(),
            protocol: SsoProtocol::Saml,
            registered_by: Some("actor".to_owned()),
        };
        assert_eq!(
            provider_description(&provider),
            "SAML · acme.example · urn:acme:idp"
        );
    }
}
