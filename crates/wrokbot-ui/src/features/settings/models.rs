//! Model-service settings. Personal custom inventory uses the authoritative management API,
//! with 3-tier load-only source ordering (`D4`), collapsed unsupported reason cards, and inline
//! streaming connectivity probe (`D3`).
mod account_bridge;
mod form;
mod oauth_login_shared;
mod revision;
pub(crate) mod sdk_gateway;
mod state;

use std::collections::{BTreeMap, BTreeSet};

use crate::api::model_connections::{ProbeError, Write, WriteError, test_connection, write};
use crate::features::channels::composer::models::{DirectoryStatus, ModelDirectory};
use crate::runtime_capabilities::{
    RuntimeCapabilitiesDirectory, SourceSurfacePolicy, source_surface_policy,
};
use crate::{
    features::layout::{
        DetailPanel, DetailPanelLayout, DetailPanelMain, PageHeader, PageShell, PageWidth,
        editor_location::EditorLocation,
    },
    i18n::{Locale, t, t_string, td_string, use_i18n},
    icons::Icon,
    primitives::{IconSize, IconView, NoticeTone, VendorBrandLogo},
};
use form::{EditTarget, ModelDeleteDialog, ModelEditor};
use leptos::prelude::*;
use openmybot_contracts::model_connections::{
    MetadataPatch, ModelConnection, ModelConnectionProbeOutcome, ModelConnectionProbeSummary,
    UpdateModelConnection,
};
use openmybot_contracts::runtime_capabilities::{RuntimeCapabilityId, RuntimeCapabilityState};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourceSectionId {
    SdkGateway,
    AccountBridge,
    Custom,
}

/// 3-tier load-only ranking (`D4`): Ready (0) → Interactive unconfigured (1) → Unsupported/Collapsed (2).
fn source_tier(
    caps: Option<RuntimeCapabilitiesDirectory>,
    section: SourceSectionId,
    has_custom_rows: bool,
) -> (u8, bool) {
    let Some(dir) = caps else {
        return match section {
            SourceSectionId::Custom => (if has_custom_rows { 0 } else { 1 }, false),
            SourceSectionId::SdkGateway | SourceSectionId::AccountBridge => (1, false),
        };
    };
    let status = dir.status.get_untracked();
    match section {
        SourceSectionId::Custom => (if has_custom_rows { 0 } else { 1 }, false),
        SourceSectionId::SdkGateway => {
            let entry = dir.entry(RuntimeCapabilityId::ModelSdkGateway);
            match source_surface_policy(status, entry) {
                SourceSurfacePolicy::Interactive { .. } => {
                    let ready = entry.is_some_and(|e| e.state() == RuntimeCapabilityState::Ready);
                    (if ready { 0 } else { 1 }, false)
                }
                SourceSurfacePolicy::ReadOnlyBlocked(_) => (2, true),
                SourceSurfacePolicy::Loading | SourceSurfacePolicy::LoadFailed => (1, false),
            }
        }
        SourceSectionId::AccountBridge => {
            let entry = dir.entry(RuntimeCapabilityId::ModelAccountBridge);
            match source_surface_policy(status, entry) {
                SourceSurfacePolicy::Interactive { .. } => {
                    let ready = entry.is_some_and(|e| e.state() == RuntimeCapabilityState::Ready);
                    (if ready { 0 } else { 1 }, false)
                }
                SourceSurfacePolicy::ReadOnlyBlocked(_) => (2, true),
                SourceSurfacePolicy::Loading | SourceSurfacePolicy::LoadFailed => (1, false),
            }
        }
    }
}

/// Personal custom-model management and gateway/account integration settings (`UI spec v5.3` §8.1).
#[component]
pub fn ModelServicesPage() -> impl IntoView {
    let i18n = use_i18n();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let directory = expect_context::<ModelDirectory>();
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

    // Load-only 3-tier sort captured once when capabilities are ready (never jumps while editing).
    let frozen_order = RwSignal::new(vec![
        (SourceSectionId::SdkGateway, false),
        (SourceSectionId::AccountBridge, false),
        (SourceSectionId::Custom, false),
    ]);
    let order_frozen = RwSignal::new(false);
    Effect::new(move |_| {
        let caps_ready = caps.is_none_or(|dir| {
            dir.status.get() == crate::runtime_capabilities::RuntimeCapabilitiesStatus::Ready
        });
        if order_frozen.get_untracked() || !caps_ready {
            return;
        }
        let has_custom = directory.rows.with_untracked(|rows| !rows.is_empty());
        let mut ranked = [
            SourceSectionId::SdkGateway,
            SourceSectionId::AccountBridge,
            SourceSectionId::Custom,
        ]
        .into_iter()
        .enumerate()
        .map(|(idx, id)| {
            let (tier, collapsed) = source_tier(caps, id, has_custom);
            (tier, idx, id, collapsed)
        })
        .collect::<Vec<_>>();
        ranked.sort_by_key(|(tier, idx, _, _)| (*tier, *idx));
        frozen_order.set(
            ranked
                .into_iter()
                .map(|(_, _, id, collapsed)| (id, collapsed))
                .collect(),
        );
        order_frozen.set(true);
    });

    let actions = expect_context::<ModelActions>();
    let reading_dir = Signal::derive(move || {
        matches!(
            directory.status.get(),
            DirectoryStatus::Idle | DirectoryStatus::Loading
        )
    });
    let top_locked = Signal::derive(move || {
        directory.status.get() != DirectoryStatus::Ready || actions.status.get().locked()
    });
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
            // 1:1 Stitch v2-settings-models top segmented filter + primary "+ Add custom model" CTA
            <div class="ob-ms-toolbar">
                <div
                    class="ob-sm-seg"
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
                                    class="ob-sm-seg-item"
                                    aria-selected=move || (source_filter.get() == item).to_string()
                                    on:click=move |_| source_filter.set(item)
                                >
                                    {label}
                                </button>
                            }
                        })
                        .collect_view()}
                </div>
                <div class="ob-ms-toolbar-actions">
                    <button
                        type="button"
                        class="ob-picker-refresh"
                        aria-label=move || t_string!(i18n, models.refresh).to_owned()
                        title=move || t_string!(i18n, models.refresh).to_owned()
                        disabled=move || reading_dir.get() || actions.status.get() == Status::Pending
                        on:click=move |_| directory.reload()
                    >
                        <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                    </button>
                    <button
                        id="model-create"
                        type="button"
                        class="ob-button"
                        data-variant="primary"
                        data-size="sm"
                        disabled=move || top_locked.get()
                        on:click=move |_| {
                            if !top_locked.get_untracked() {
                                actions.status.set(Status::Idle);
                                editor.open("model-new", None);
                            }
                        }
                    >
                        <IconView icon=Icon::Plus size=IconSize::Inline />
                        {move || t!(i18n, models.custom_add)}
                    </button>
                </div>
            </div>
            {move || {
                frozen_order
                    .get()
                    .into_iter()
                    .map(|(section, collapsed)| match section {
                        SourceSectionId::SdkGateway => view! {
                            <div hidden=move || !source_filter.get().shows_sdk_gateway()>
                                {if collapsed {
                                    view! {
                                        <details class="ob-source-collapsed">
                                            <summary>
                                                <span>{move || t!(i18n, models.gateway)}</span>
                                                <span class="ob-source-collapsed-tag">{move || t!(i18n, models.source_unavailable_title)}</span>
                                            </summary>
                                            <div class="ob-source-collapsed-body">
                                                <sdk_gateway::SdkGatewaySection />
                                            </div>
                                        </details>
                                    }
                                    .into_any()
                                } else {
                                    let tier_ready = caps.is_some_and(|dir| {
                                        dir.entry(RuntimeCapabilityId::ModelSdkGateway)
                                            .is_some_and(|e| e.state() == RuntimeCapabilityState::Ready)
                                    });
                                    view! {
                                        <section class="ob-sm-section" aria-labelledby="model-sdk-gateway">
                                            <div class="ob-sm-section-head">
                                                <h2 id="model-sdk-gateway" class="ob-sm-section-title">
                                                    {move || t!(i18n, models.gateway)}
                                                </h2>
                                                <span class="ob-ms-tier-tag">
                                                    {move || if tier_ready {
                                                        t_string!(i18n, models.section_connected).to_owned()
                                                    } else {
                                                        t_string!(i18n, models.section_unconnected_ready).to_owned()
                                                    }}
                                                </span>
                                            </div>
                                            <sdk_gateway::SdkGatewaySection />
                                        </section>
                                    }
                                    .into_any()
                                }}
                            </div>
                        }
                        .into_any(),
                        SourceSectionId::AccountBridge => view! {
                            <div hidden=move || !source_filter.get().shows_account_bridge()>
                                {if collapsed {
                                    view! {
                                        <details class="ob-source-collapsed">
                                            <summary>
                                                <span>{move || t!(i18n, models.bridge)}</span>
                                                <span class="ob-source-collapsed-tag">{move || t!(i18n, models.source_unavailable_title)}</span>
                                            </summary>
                                            <div class="ob-source-collapsed-body">
                                                <account_bridge::AccountBridgeSection />
                                            </div>
                                        </details>
                                    }
                                    .into_any()
                                } else {
                                    let tier_ready = caps.is_some_and(|dir| {
                                        dir.entry(RuntimeCapabilityId::ModelAccountBridge)
                                            .is_some_and(|e| e.state() == RuntimeCapabilityState::Ready)
                                    });
                                    view! {
                                        <section class="ob-sm-section" aria-labelledby="model-account-bridge">
                                            <div class="ob-sm-section-head">
                                                <h2 id="model-account-bridge" class="ob-sm-section-title">
                                                    {move || t!(i18n, models.bridge)}
                                                </h2>
                                                <span class="ob-ms-tier-tag">
                                                    {move || if tier_ready {
                                                        t_string!(i18n, models.section_connected).to_owned()
                                                    } else {
                                                        t_string!(i18n, models.section_unconnected_ready).to_owned()
                                                    }}
                                                </span>
                                            </div>
                                            <account_bridge::AccountBridgeSection />
                                        </section>
                                    }
                                    .into_any()
                                }}
                            </div>
                        }
                        .into_any(),
                        SourceSectionId::Custom => view! {
                            <div hidden=move || !source_filter.get().shows_custom()>
                                <section class="ob-sm-section" aria-labelledby="model-custom">
                                    <div class="ob-sm-section-head">
                                        <h2 id="model-custom" class="ob-sm-section-title">
                                            {move || t!(i18n, models.custom)}
                                        </h2>
                                        <span class="ob-ms-tier-tag">
                                            {move || t!(i18n, models.section_custom_count, count = directory.rows.with(Vec::len))}
                                        </span>
                                    </div>
                                    <CustomConnections editor/>
                                </section>
                            </div>
                        }
                        .into_any(),
                    })
                    .collect_view()
            }}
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

fn probe_outcome_label(locale: Locale, outcome: ModelConnectionProbeOutcome) -> &'static str {
    match outcome {
        ModelConnectionProbeOutcome::Reachable => {
            td_string!(locale, models.probe_outcome_reachable)
        }
        ModelConnectionProbeOutcome::AuthFailed => {
            td_string!(locale, models.probe_outcome_auth_failed)
        }
        ModelConnectionProbeOutcome::RateLimited => {
            td_string!(locale, models.probe_outcome_rate_limited)
        }
        ModelConnectionProbeOutcome::ModelNotFound => {
            td_string!(locale, models.probe_outcome_model_not_found)
        }
        ModelConnectionProbeOutcome::EndpointNotFound => {
            td_string!(locale, models.probe_outcome_endpoint_not_found)
        }
        ModelConnectionProbeOutcome::TlsError => td_string!(locale, models.probe_outcome_tls_error),
        ModelConnectionProbeOutcome::Timeout => td_string!(locale, models.probe_outcome_timeout),
        ModelConnectionProbeOutcome::NetworkBlocked => {
            td_string!(locale, models.probe_outcome_network_blocked)
        }
        ModelConnectionProbeOutcome::UpstreamError => {
            td_string!(locale, models.probe_outcome_upstream_error)
        }
        ModelConnectionProbeOutcome::InvalidResponse => {
            td_string!(locale, models.probe_outcome_invalid_response)
        }
    }
}

#[component]
fn CustomConnections(editor: EditorLocation) -> impl IntoView {
    let i18n = use_i18n();
    let actions = expect_context::<ModelActions>();
    let directory = expect_context::<ModelDirectory>();
    let probing_ids = RwSignal::new(BTreeSet::<String>::new());
    let toggling_ids = RwSignal::new(BTreeSet::<String>::new());
    let probe_overrides = RwSignal::new(BTreeMap::<String, ModelConnectionProbeSummary>::new());
    let probe_notice = RwSignal::new(None::<(NoticeTone, String)>);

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

    let run_probe = UnsyncCallback::new(move |(id, revision): (String, i64)| {
        if probing_ids.with_untracked(|set| set.contains(&id)) {
            return;
        }
        probe_notice.set(None);
        probing_ids.update(|set| {
            set.insert(id.clone());
        });
        let locale = i18n.get_locale();
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let outcome = test_connection(&id, revision).await;
            probing_ids.update(|set| {
                set.remove(&id);
            });
            match outcome {
                Ok(result) => {
                    probe_overrides.update(|map| {
                        map.insert(
                            id.clone(),
                            ModelConnectionProbeSummary {
                                outcome: result.outcome,
                                http_status: result.http_status,
                                latency_ms: result.latency_ms,
                                tested_at: result.tested_at,
                            },
                        );
                    });
                }
                Err(ProbeError::RateLimited) => {
                    probe_notice.set(Some((
                        NoticeTone::Caution,
                        td_string!(locale, models.probe_rate_limited).to_owned(),
                    )));
                }
                Err(ProbeError::Rejected(crate::api::ApiError::Conflict)) => {
                    directory.reload();
                }
                Err(_) => {
                    probe_notice.set(Some((
                        NoticeTone::Error,
                        td_string!(locale, models.probe_failed).to_owned(),
                    )));
                }
            }
        });
    });

    let toggle_enabled = UnsyncCallback::new(move |row: ModelConnection| {
        if toggling_ids.with_untracked(|set| set.contains(&row.id)) {
            return;
        }
        let id = row.id.clone();
        toggling_ids.update(|set| {
            set.insert(id.clone());
        });
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let input = UpdateModelConnection {
                expected_revision: row.revision,
                name: row.name,
                protocol: row.protocol,
                endpoint: row.endpoint,
                model: row.model,
                enabled: !row.enabled,
                api_key: None,
                image_input: MetadataPatch::Preserve,
                supported_thinking_efforts: MetadataPatch::Preserve,
                default_thinking_effort: MetadataPatch::Preserve,
                vendor_brand: MetadataPatch::Preserve,
            };
            let _ = write(Write::Update(id.clone(), input)).await;
            toggling_ids.update(|set| {
                set.remove(&id);
            });
            directory.reload();
        });
    });

    view! {
        <div class="ob-sm-group-card">
            {move || probe_notice.get().map(|(tone, message)| view! {
                <div class="ob-ms-model-row">
                    {oauth_login_shared::render_inline_notices(vec![(tone, message)])}
                </div>
            })}
            {move || {
                let locale = i18n.get_locale();
                match actions.status.get() {
                    Status::Pending => view! {
                        <div class="ob-ms-model-row">
                            <p class="ob-preference-saving m-0" role="status">{td_string!(locale, models.saving)}</p>
                        </div>
                    }.into_any(),
                    Status::Saved => view! {
                        <div class="ob-ms-model-row">
                            <p class="ob-preference-saving m-0" role="status">{td_string!(locale, models.saved)}</p>
                        </div>
                    }.into_any(),
                    Status::Failed(WriteError::Unknown) => view! {
                        <div class="ob-ms-model-row">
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
                        <div class="ob-ms-model-row">
                            <p class="ob-loading m-0" role="status">{td_string!(locale, common.loading)}</p>
                        </div>
                    }.into_any();
                }
                if directory.status.get() == DirectoryStatus::Failed {
                    return view! {
                        <div class="ob-ms-model-row">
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
                        <div class="ob-ms-model-row">
                            <p class="text-xs text-fg-muted m-0">{td_string!(locale, models.empty)}</p>
                        </div>
                    }.into_any();
                }
                let is_locked = locked.get();
                let edit_label = td_string!(locale, models.edit);
                let remove_label = td_string!(locale, models.remove);
                let test_label = td_string!(locale, models.probe_test);
                let testing_label = td_string!(locale, models.probe_testing);
                let never_hint = td_string!(locale, models.probe_never_hint);
                let overrides = probe_overrides.get();
                let probing = probing_ids.get();
                let toggling = toggling_ids.get();

                rows.into_iter()
                    .map(|row| {
                        let row_for_toggle = row.clone();
                        let probe_id = row.id.clone();
                        let probe_rev = row.revision;
                        let edit_id = row.id.clone();
                        let delete_id = row.id.clone();
                        let enabled = row.enabled;
                        let is_probing = probing.contains(&row.id);
                        let is_toggling = toggling.contains(&row.id);
                        let last_probe = overrides.get(&row.id).cloned().or(row.last_probe);
                        let proto_short = match row.protocol {
                            openmybot_contracts::model_connections::CustomModelProtocol::AnthropicMessages => "Anthropic",
                            _ => "OpenAI",
                        };
                        let key_missing = !row.has_credential;
                        let (probe_tone, probe_text) = match last_probe {
                            Some(summary) => {
                                let tone = match summary.outcome {
                                    ModelConnectionProbeOutcome::Reachable => "ready",
                                    ModelConnectionProbeOutcome::RateLimited
                                    | ModelConnectionProbeOutcome::Timeout => "caution",
                                    _ => "danger",
                                };
                                let outcome_text = probe_outcome_label(locale, summary.outcome);
                                let detail = if summary.outcome == ModelConnectionProbeOutcome::Reachable {
                                    format!("{outcome_text} · {} ms", summary.latency_ms)
                                } else if let Some(code) = summary.http_status {
                                    format!("{outcome_text} ({code})")
                                } else {
                                    outcome_text.to_owned()
                                };
                                (tone, detail)
                            }
                            None => ("muted", never_hint.to_owned()),
                        };
                        let logo_model = row.model.clone();
                        let logo_name = row.name.clone();
                        let logo_brand = row.vendor_brand;
                        let endpoint_title = row.endpoint.clone();
                        let endpoint_short = row.endpoint;
                        view! {
                            <div class="ob-ms-model-row">
                                <div class="ob-ms-model-left">
                                    <span class="ob-ms-brand-box">
                                        <VendorBrandLogo model=logo_model name=logo_name brand=logo_brand />
                                    </span>
                                    <div class="ob-ms-model-copy">
                                        <div class="ob-ms-model-title-line">
                                            <span class="ob-ms-model-name">{row.name}</span>
                                            <code class="ob-ms-model-id">{row.model}</code>
                                            <span class="ob-ms-cap-pill">{proto_short}</span>
                                            {(!enabled).then(|| view! {
                                                <span class="ob-ms-cap-pill">{td_string!(locale, models.disabled)}</span>
                                            })}
                                            {key_missing.then(|| view! {
                                                <span class="ob-ms-cap-pill">{td_string!(locale, models.key_missing)}</span>
                                            })}
                                        </div>
                                        <div class="ob-ms-probe-line" data-tone=probe_tone>
                                            <span class="ob-status-dot" data-tone=probe_tone aria-hidden="true" />
                                            <span>{probe_text}</span>
                                            <span class="ob-ms-endpoint" title=endpoint_title>{endpoint_short}</span>
                                        </div>
                                    </div>
                                </div>
                                <div class="ob-ms-row-actions">
                                    <button
                                        type="button"
                                        class="ob-button"
                                        data-variant="chip"
                                        data-size="sm"
                                        disabled=is_locked || is_probing
                                        on:click=move |_| run_probe.run((probe_id.clone(), probe_rev))
                                    >
                                        {if is_probing { testing_label } else { test_label }}
                                    </button>
                                    <button
                                        type="button"
                                        class="ob-ms-icon-btn"
                                        aria-label=edit_label
                                        title=edit_label
                                        disabled=is_locked
                                        on:click=move |_| open.run(EditTarget::Edit(edit_id.clone()))
                                    >
                                        <IconView icon=Icon::Pencil size=IconSize::Inline />
                                    </button>
                                    <button
                                        type="button"
                                        class="ob-ms-icon-btn ob-ms-icon-btn--danger"
                                        aria-label=remove_label
                                        title=remove_label
                                        disabled=is_locked
                                        on:click=move |_| open.run(EditTarget::Delete(delete_id.clone()))
                                    >
                                        <IconView icon=Icon::Trash2 size=IconSize::Inline />
                                    </button>
                                    <button
                                        type="button"
                                        role="switch"
                                        class="ob-switch ob-ms-switch"
                                        aria-checked=if enabled { "true" } else { "false" }
                                        aria-label=if enabled { td_string!(locale, models.enabled) } else { td_string!(locale, models.disabled) }
                                        data-state=enabled.then_some("checked")
                                        disabled=is_locked || is_toggling
                                        on:click=move |_| toggle_enabled.run(row_for_toggle.clone())
                                    >
                                        <span class="ob-switch-thumb" aria-hidden="true"></span>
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
