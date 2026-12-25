//! Zone 4 (`WorkspaceTab::Results`) run artifacts list, streaming preview/download, and deletion.

use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::artifacts::{ArtifactDeletionState, ArtifactMetadata};
use openmybot_contracts::{
    artifacts::{ArtifactGoneStatus, ArtifactRecordMetadata, ArtifactRetentionClass},
    ids::{ActorId, RunId, ThreadId},
};

#[cfg(target_arch = "wasm32")]
use crate::api::artifacts::{
    ArtifactDeleteError, ArtifactReadError, ArtifactReadMode, ArtifactReadOutput,
    MAX_PREVIEW_TEXT_BYTES, delete_artifact, get_run_artifact_metadata, list_source_run_artifacts,
    read_artifact_verified,
};
use crate::api::artifacts::{MetadataError, is_previewable_text_media_type};
use crate::api::desktop_transport::is_tauri_host;
use crate::features::channels::artifacts::ArtifactActions;
use crate::features::channels::run_observation::{OutputPhase, RunObservation};
use crate::i18n::{t_string, use_i18n};
use crate::primitives::{
    Badge, BadgeTone, Button, ButtonSize, ButtonVariant, CopyButton, Dialog, DialogBody,
    DialogContent, DialogFooter, Notice, NoticePresentation, NoticeTone,
};
use crate::shell::app_sidebar::use_shell_account;

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum RowContent {
    Loading,
    Available(Box<ArtifactRecordMetadata>),
    FailedPartial(Box<ArtifactRecordMetadata>),
    Gone(ArtifactGoneStatus),
    Error(MetadataError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreviewData {
    text: String,
    truncated: bool,
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowActionNotice {
    ReadUnavailable,
    ReadQuotaExceeded,
    ReadFailed,
    DownloadFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ArtifactRowEntry {
    id: String,
    content: RowContent,
    preview_busy: bool,
    download_busy: bool,
    preview: Option<PreviewData>,
    action_notice: Option<RowActionNotice>,
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
impl ArtifactRowEntry {
    fn loading(id: String) -> Self {
        Self {
            id,
            content: RowContent::Loading,
            preview_busy: false,
            download_busy: false,
            preview: None,
            action_notice: None,
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeleteDialogPhase {
    Confirm,
    Submitting,
    Pending,
    NeedsConfirmation,
    Conflict,
    Unavailable,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DeleteTarget {
    artifact_id: String,
    thread_id: ThreadId,
    run_id: RunId,
    phase: DeleteDialogPhase,
}

/// Web hosts support verified Blob downloads; Desktop suppresses `<a download>` because the
/// native WebView handler cancels browser downloads until a host safe-save flow exists.
pub(crate) const fn artifact_download_available(is_desktop: bool) -> bool {
    !is_desktop
}

/// Deletion is restricted to `Available` + `ExplicitSaved` artifacts owned by the current actor.
pub(crate) fn can_delete_artifact(
    record: &ArtifactRecordMetadata,
    current_actor: Option<&ActorId>,
) -> bool {
    record.retention_class == ArtifactRetentionClass::ExplicitSaved
        && current_actor.is_some_and(|actor| *actor == record.owner_actor_id)
}

fn short_artifact_id(id: &str) -> String {
    if id.len() <= 14 {
        return id.to_owned();
    }
    format!("{}…{}", &id[..8], &id[id.len() - 4..])
}

fn format_byte_length(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{:.2} MiB", bytes as f64 / MIB)
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn download_filename(artifact_id: &str, media_type: &str) -> String {
    let essence = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ext = match essence.as_str() {
        "text/plain" => "txt",
        "text/markdown" => "md",
        "text/csv" => "csv",
        "text/html" => "html",
        "application/json" => "json",
        "application/pdf" => "pdf",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        _ => "bin",
    };
    let prefix: String = artifact_id
        .chars()
        .take(12)
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
        .collect();
    let stem = if prefix.is_empty() {
        "artifact".to_owned()
    } else {
        format!("artifact-{prefix}")
    };
    format!("{stem}.{ext}")
}

#[inline(never)]
fn inline_notice(tone: NoticeTone, text: &'static str) -> AnyView {
    view! {
        <Notice tone presentation=NoticePresentation::Inline>
            <span>{text}</span>
        </Notice>
    }
    .into_any()
}

#[inline(never)]
fn status_badge(tone: BadgeTone, text: &'static str) -> AnyView {
    view! { <Badge tone>{text}</Badge> }.into_any()
}

#[inline(never)]
fn small_action_button(
    variant: ButtonVariant,
    label: &'static str,
    busy: bool,
    on_activate: UnsyncCallback<()>,
) -> AnyView {
    view! {
        <Button variant size=ButtonSize::Small disabled=busy loading=busy on_activate>
            {label}
        </Button>
    }
    .into_any()
}

type RunScope = (RunId, bool);
type RunIdentity = (ThreadId, RunId);
type FetchKey = (ThreadId, RunId, bool, u64, u64);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FetchTracker {
    identity: Option<RunIdentity>,
    fetched: Option<FetchKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FetchTransition {
    Noop,
    ClearOnly,
    Fetch { clear_rows: bool },
}

fn project_run_scope(observation: Option<&RunObservation>) -> Option<RunScope> {
    observation.map(|row| (row.run.clone(), row.phase != OutputPhase::Running))
}

fn plan_fetch_transition(
    prev: &FetchTracker,
    is_active: bool,
    thread: Option<&ThreadId>,
    scope: Option<&RunScope>,
    catalog_rev: u64,
    manual_rev: u64,
) -> (FetchTracker, FetchTransition) {
    let next_identity = thread
        .zip(scope)
        .map(|(tid, (rid, _))| (tid.clone(), rid.clone()));
    let identity_changed = next_identity != prev.identity;
    let Some(((tid, rid), (_, is_terminal))) = next_identity.clone().zip(scope.cloned()) else {
        let transition = if prev.identity.is_some() || prev.fetched.is_some() {
            FetchTransition::ClearOnly
        } else {
            FetchTransition::Noop
        };
        return (FetchTracker::default(), transition);
    };
    let next_key: FetchKey = (tid, rid, is_terminal, catalog_rev, manual_rev);
    if !is_active {
        let next = FetchTracker {
            identity: next_identity,
            fetched: if identity_changed {
                None
            } else {
                prev.fetched.clone()
            },
        };
        let transition = if identity_changed && (prev.identity.is_some() || prev.fetched.is_some())
        {
            FetchTransition::ClearOnly
        } else {
            FetchTransition::Noop
        };
        return (next, transition);
    }
    if !identity_changed && prev.fetched.as_ref() == Some(&next_key) {
        return (prev.clone(), FetchTransition::Noop);
    }
    (
        FetchTracker {
            identity: next_identity,
            fetched: Some(next_key),
        },
        FetchTransition::Fetch {
            clear_rows: identity_changed,
        },
    )
}

/// Render the current-run artifacts section inside Zone 4 `#workspace-results`.
///
/// Only fetches when `active && thread.is_some() && run.is_some()`. Renders nothing when the
/// current run has no artifacts and no load error.
#[inline(never)]
pub(crate) fn run_artifacts_section(
    active: Signal<bool>,
    thread: Signal<Option<ThreadId>>,
    observation: Signal<Option<RunObservation>>,
) -> AnyView {
    let i18n = use_i18n();
    let artifact_actions = expect_context::<ArtifactActions>();
    let account = use_shell_account();
    let rows = RwSignal::new(Vec::<ArtifactRowEntry>::new());
    let list_loading = RwSignal::new(false);
    let list_error = RwSignal::new(false);
    let manual_refresh = RwSignal::new(0_u64);
    let load_generation = RwSignal::new(0_u64);
    let delete_open = RwSignal::new(false);
    let delete_target = RwSignal::new(None::<DeleteTarget>);
    let run_scope = Memo::new(move |_| observation.with(|obs| project_run_scope(obs.as_ref())));

    Effect::new(move |prev: Option<FetchTracker>| {
        let prev = prev.unwrap_or_default();
        let is_active = active.get();
        let current_thread = thread.get();
        let current_scope = run_scope.get();
        let catalog_rev = artifact_actions.catalog_revision.get();
        let manual_rev = manual_refresh.get();

        let (next, transition) = plan_fetch_transition(
            &prev,
            is_active,
            current_thread.as_ref(),
            current_scope.as_ref(),
            catalog_rev,
            manual_rev,
        );
        match transition {
            FetchTransition::Noop => return next,
            FetchTransition::ClearOnly => {
                load_generation.update(|g| *g = g.wrapping_add(1));
                rows.set(Vec::new());
                list_loading.set(false);
                list_error.set(false);
                return next;
            }
            FetchTransition::Fetch { clear_rows } => {
                if clear_rows {
                    rows.set(Vec::new());
                }
            }
        }
        let Some((tid, rid)) = next.identity.clone() else {
            return next;
        };
        let mut generation = 0_u64;
        load_generation.update(|g| {
            *g = g.wrapping_add(1);
            generation = *g;
        });
        list_loading.set(true);
        list_error.set(false);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let listed = list_source_run_artifacts(tid.clone(), rid.clone()).await;
            if load_generation.try_get_untracked() != Some(generation) {
                return;
            }
            match listed {
                Ok(ids) => {
                    list_loading.set(false);
                    if ids.is_empty() {
                        rows.set(Vec::new());
                        return;
                    }
                    rows.set(ids.iter().cloned().map(ArtifactRowEntry::loading).collect());
                    for id in ids {
                        let meta =
                            get_run_artifact_metadata(id.clone(), tid.clone(), rid.clone()).await;
                        if load_generation.try_get_untracked() != Some(generation) {
                            return;
                        }
                        let content = match meta {
                            Ok(ArtifactMetadata::Available(record)) => {
                                RowContent::Available(Box::new(record))
                            }
                            Ok(ArtifactMetadata::FailedPartial(record)) => {
                                RowContent::FailedPartial(Box::new(record))
                            }
                            Ok(ArtifactMetadata::Deleted(_)) => {
                                RowContent::Gone(ArtifactGoneStatus::Deleted)
                            }
                            Ok(ArtifactMetadata::Expired(_)) => {
                                RowContent::Gone(ArtifactGoneStatus::Expired)
                            }
                            Err(MetadataError::Gone(status)) => RowContent::Gone(status),
                            Err(err) => RowContent::Error(err),
                        };
                        let _ = rows.try_update(|list| {
                            if let Some(entry) = list.iter_mut().find(|entry| entry.id == id) {
                                entry.content = content;
                            }
                        });
                    }
                }
                Err(_) => {
                    rows.set(Vec::new());
                    list_loading.set(false);
                    list_error.set(true);
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (tid, rid, generation);
            list_loading.set(false);
        }
        next
    });

    let desktop_host = is_tauri_host();

    view! {
        {move || {
            let _ = i18n.get_locale();
            let loading = list_loading.get();
            let failed = list_error.get();
            let current_rows = rows.get();
            if !active.get()
                || thread.with(Option::is_none)
                || run_scope.with(Option::is_none)
                || (!loading && !failed && current_rows.is_empty())
            {
                return ().into_any();
            }
            let current_actor = account
                .current_user
                .with(|user| user.as_ref().map(|u| u.id.clone()));
            let has_available = current_rows
                .iter()
                .any(|entry| matches!(entry.content, RowContent::Available(_)));
            let refresh_btn = small_action_button(
                ButtonVariant::Ghost,
                t_string!(i18n, common.refresh),
                loading,
                UnsyncCallback::new(move |_| {
                    manual_refresh.update(|counter| *counter = counter.wrapping_add(1));
                }),
            );
            let row_views: Vec<AnyView> = current_rows
                .into_iter()
                .map(|entry| {
                    render_artifact_row(
                        i18n,
                        entry,
                        rows,
                        load_generation,
                        current_actor.as_ref(),
                        thread,
                        run_scope,
                        delete_open,
                        delete_target,
                        desktop_host,
                    )
                })
                .collect();
            let heading = t_string!(i18n, artifacts.run_section_title);
            let loading_view = (loading && row_views.is_empty()).then(|| {
                let text = t_string!(i18n, common.loading);
                view! { <div class="ob-loading" role="status">{text}</div> }.into_any()
            });
            let error_view = failed.then(|| {
                inline_notice(NoticeTone::Error, t_string!(i18n, artifacts.run_list_error))
            });
            let desktop_note = (desktop_host && has_available).then(|| {
                let note = t_string!(i18n, artifacts.desktop_download_unavailable);
                view! { <div class="ob-readonly-capability-bar" role="status">{note}</div> }
                    .into_any()
            });
            view! {
                <div>
                    <div class="ob-compact-row">
                        <div class="ob-compact-row-main"><h3>{heading}</h3></div>
                        <div class="ob-compact-row-actions">{refresh_btn}</div>
                    </div>
                    {loading_view}
                    {error_view}
                    {row_views}
                    {desktop_note}
                </div>
            }
            .into_any()
        }}
        {artifact_delete_dialog(delete_open, delete_target, rows)}
    }
    .into_any()
}

#[inline(never)]
fn start_preview_toggle(
    target_id: String,
    already_open: bool,
    busy: bool,
    rows: RwSignal<Vec<ArtifactRowEntry>>,
    load_generation: RwSignal<u64>,
) {
    if already_open {
        rows.update(|list| {
            if let Some(row) = list.iter_mut().find(|item| item.id == target_id) {
                row.preview = None;
                row.action_notice = None;
            }
        });
        return;
    }
    if busy {
        return;
    }
    let gen_at_start = load_generation.get_untracked();
    rows.update(|list| {
        if let Some(row) = list.iter_mut().find(|item| item.id == target_id) {
            row.preview_busy = true;
            row.action_notice = None;
        }
    });
    #[cfg(target_arch = "wasm32")]
    leptos::task::spawn_local_scoped_with_cancellation(async move {
        let result = read_artifact_verified(
            target_id.clone(),
            ArtifactReadMode::PreviewText {
                max_bytes: MAX_PREVIEW_TEXT_BYTES,
            },
        )
        .await;
        if load_generation.try_get_untracked() != Some(gen_at_start) {
            return;
        }
        let _ = rows.try_update(|list| {
            if let Some(row) = list.iter_mut().find(|item| item.id == target_id) {
                row.preview_busy = false;
                match result {
                    Ok(ArtifactReadOutput::PreviewText { text, truncated }) => {
                        row.preview = Some(PreviewData { text, truncated });
                    }
                    Ok(ArtifactReadOutput::FullChunks(_)) => {
                        row.action_notice = Some(RowActionNotice::ReadFailed);
                    }
                    Err(ArtifactReadError::Gone(status)) => {
                        row.content = RowContent::Gone(status);
                        row.preview = None;
                    }
                    Err(ArtifactReadError::Unavailable) => {
                        row.action_notice = Some(RowActionNotice::ReadUnavailable);
                    }
                    Err(ArtifactReadError::QuotaExceeded) => {
                        row.action_notice = Some(RowActionNotice::ReadQuotaExceeded);
                    }
                    Err(_) => {
                        row.action_notice = Some(RowActionNotice::ReadFailed);
                    }
                }
            }
        });
    });
    #[cfg(not(target_arch = "wasm32"))]
    let _ = gen_at_start;
}

#[inline(never)]
fn start_web_download(
    target_id: String,
    media_type: String,
    busy: bool,
    desktop_host: bool,
    rows: RwSignal<Vec<ArtifactRowEntry>>,
    load_generation: RwSignal<u64>,
) {
    if !artifact_download_available(desktop_host) || busy {
        return;
    }
    let gen_at_start = load_generation.get_untracked();
    rows.update(|list| {
        if let Some(row) = list.iter_mut().find(|item| item.id == target_id) {
            row.download_busy = true;
            row.action_notice = None;
        }
    });
    #[cfg(target_arch = "wasm32")]
    leptos::task::spawn_local_scoped_with_cancellation(async move {
        let result = read_artifact_verified(target_id.clone(), ArtifactReadMode::FullBytes).await;
        if load_generation.try_get_untracked() != Some(gen_at_start) {
            return;
        }
        let _ = rows.try_update(|list| {
            if let Some(row) = list.iter_mut().find(|item| item.id == target_id) {
                row.download_busy = false;
                match result {
                    Ok(ArtifactReadOutput::FullChunks(chunks)) => {
                        if trigger_web_download(chunks, &media_type, &target_id).is_err() {
                            row.action_notice = Some(RowActionNotice::DownloadFailed);
                        }
                    }
                    Ok(ArtifactReadOutput::PreviewText { .. }) => {
                        row.action_notice = Some(RowActionNotice::DownloadFailed);
                    }
                    Err(ArtifactReadError::Gone(status)) => {
                        row.content = RowContent::Gone(status);
                        row.preview = None;
                    }
                    Err(ArtifactReadError::Unavailable) => {
                        row.action_notice = Some(RowActionNotice::ReadUnavailable);
                    }
                    Err(ArtifactReadError::QuotaExceeded) => {
                        row.action_notice = Some(RowActionNotice::ReadQuotaExceeded);
                    }
                    Err(_) => {
                        row.action_notice = Some(RowActionNotice::DownloadFailed);
                    }
                }
            }
        });
    });
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (media_type, gen_at_start);
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn render_artifact_row(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    entry: ArtifactRowEntry,
    rows: RwSignal<Vec<ArtifactRowEntry>>,
    load_generation: RwSignal<u64>,
    current_actor: Option<&ActorId>,
    thread: Signal<Option<ThreadId>>,
    run_scope: Memo<Option<RunScope>>,
    delete_open: RwSignal<bool>,
    delete_target: RwSignal<Option<DeleteTarget>>,
    desktop_host: bool,
) -> AnyView {
    let short_id = short_artifact_id(&entry.id);
    let row_body = match entry.content {
        RowContent::Loading => {
            let text = t_string!(i18n, artifacts.loading);
            view! {
                <div class="ob-compact-row">
                    <div class="ob-compact-row-main">
                        <code>{short_id}</code>
                        <span class="ob-compact-row-meta">{text}</span>
                    </div>
                </div>
            }
            .into_any()
        }
        RowContent::Available(record) => {
            let retention = match record.retention_class {
                ArtifactRetentionClass::ExplicitSaved => {
                    t_string!(i18n, artifacts.retention_explicit_saved)
                }
                ArtifactRetentionClass::RunOutput => {
                    t_string!(i18n, artifacts.retention_run_output)
                }
            };
            let mut actions: Vec<AnyView> = Vec::new();
            if is_previewable_text_media_type(&record.media_type) {
                let id_for_preview = entry.id.clone();
                let preview_open = entry.preview.is_some();
                let busy = entry.preview_busy;
                let label = if preview_open {
                    t_string!(i18n, artifacts.hide_preview)
                } else {
                    t_string!(i18n, artifacts.preview)
                };
                actions.push(small_action_button(
                    ButtonVariant::Ghost,
                    label,
                    busy,
                    UnsyncCallback::new(move |_| {
                        start_preview_toggle(
                            id_for_preview.clone(),
                            preview_open,
                            busy,
                            rows,
                            load_generation,
                        );
                    }),
                ));
            }
            if artifact_download_available(desktop_host) {
                let id_for_dl = entry.id.clone();
                let media_for_dl = record.media_type.clone();
                let busy = entry.download_busy;
                actions.push(small_action_button(
                    ButtonVariant::Ghost,
                    t_string!(i18n, artifacts.download),
                    busy,
                    UnsyncCallback::new(move |_| {
                        start_web_download(
                            id_for_dl.clone(),
                            media_for_dl.clone(),
                            busy,
                            desktop_host,
                            rows,
                            load_generation,
                        );
                    }),
                ));
            }
            if can_delete_artifact(&record, current_actor) {
                let id_for_del = entry.id.clone();
                actions.push(small_action_button(
                    ButtonVariant::DangerText,
                    t_string!(i18n, artifacts.delete),
                    false,
                    UnsyncCallback::new(move |_| {
                        let Some(tid) = thread.get_untracked() else {
                            return;
                        };
                        let Some(rid) = run_scope
                            .with_untracked(|scope| scope.as_ref().map(|(r, _)| r.clone()))
                        else {
                            return;
                        };
                        delete_target.set(Some(DeleteTarget {
                            artifact_id: id_for_del.clone(),
                            thread_id: tid,
                            run_id: rid,
                            phase: DeleteDialogPhase::Confirm,
                        }));
                        delete_open.set(true);
                    }),
                ));
            }
            let size = format_byte_length(record.byte_length);
            let ret_badge = status_badge(BadgeTone::Neutral, retention);
            let avail_badge =
                status_badge(BadgeTone::Success, t_string!(i18n, artifacts.available));
            view! {
                <div class="ob-compact-row">
                    <div class="ob-compact-row-main">
                        <code>{short_id}</code>
                        <span class="ob-compact-row-meta">
                            <span>{record.media_type}</span>
                            <span>{size}</span>
                            {ret_badge}
                            {avail_badge}
                        </span>
                    </div>
                    <div class="ob-compact-row-actions">{actions}</div>
                </div>
            }
            .into_any()
        }
        RowContent::FailedPartial(record) => {
            let retention = match record.retention_class {
                ArtifactRetentionClass::ExplicitSaved => {
                    t_string!(i18n, artifacts.retention_explicit_saved)
                }
                ArtifactRetentionClass::RunOutput => {
                    t_string!(i18n, artifacts.retention_run_output)
                }
            };
            let size = format_byte_length(record.byte_length);
            let ret_badge = status_badge(BadgeTone::Neutral, retention);
            let fail_badge = status_badge(
                BadgeTone::Caution,
                t_string!(i18n, artifacts.failed_partial),
            );
            view! {
                <div class="ob-compact-row">
                    <div class="ob-compact-row-main">
                        <code>{short_id}</code>
                        <span class="ob-compact-row-meta">
                            <span>{record.media_type}</span>
                            <span>{size}</span>
                            {ret_badge}
                            {fail_badge}
                        </span>
                    </div>
                </div>
            }
            .into_any()
        }
        RowContent::Gone(status) => {
            let label = match status {
                ArtifactGoneStatus::Deleted => t_string!(i18n, artifacts.status_deleted),
                ArtifactGoneStatus::Expired => t_string!(i18n, artifacts.status_expired),
            };
            let gone_badge = status_badge(BadgeTone::Neutral, label);
            view! {
                <div class="ob-compact-row">
                    <div class="ob-compact-row-main">
                        <code>{short_id}</code>
                        <span class="ob-compact-row-meta">{gone_badge}</span>
                    </div>
                </div>
            }
            .into_any()
        }
        RowContent::Error(err) => {
            let text = match err {
                MetadataError::Unauthorized => t_string!(i18n, artifacts.unauthorized),
                MetadataError::Forbidden | MetadataError::NotFound => {
                    t_string!(i18n, artifacts.not_visible)
                }
                MetadataError::Unavailable => t_string!(i18n, artifacts.unavailable),
                MetadataError::InvalidResponse | MetadataError::Gone(_) => {
                    t_string!(i18n, artifacts.invalid_response)
                }
            };
            let notice = inline_notice(NoticeTone::Caution, text);
            view! {
                <div class="ob-compact-row">
                    <div class="ob-compact-row-main">
                        <code>{short_id}</code>
                        {notice}
                    </div>
                </div>
            }
            .into_any()
        }
    };

    let action_notice = entry.action_notice.map(|notice| {
        let (tone, text) = match notice {
            RowActionNotice::ReadUnavailable => (
                NoticeTone::Caution,
                t_string!(i18n, artifacts.read_unavailable),
            ),
            RowActionNotice::ReadQuotaExceeded => (
                NoticeTone::Caution,
                t_string!(i18n, artifacts.read_quota_exceeded),
            ),
            RowActionNotice::ReadFailed => {
                (NoticeTone::Error, t_string!(i18n, artifacts.read_failed))
            }
            RowActionNotice::DownloadFailed => (
                NoticeTone::Error,
                t_string!(i18n, artifacts.download_failed),
            ),
        };
        inline_notice(tone, text)
    });

    let preview_view = entry.preview.map(|preview| {
        let copy_text = preview.text.clone();
        let trunc_notice = preview.truncated.then(|| {
            inline_notice(
                NoticeTone::Status,
                t_string!(i18n, artifacts.preview_truncated),
            )
        });
        view! {
            <div class="ob-workspace-event">
                <div class="ob-compact-row-actions">
                    <CopyButton text=copy_text />
                </div>
                {trunc_notice}
                <pre>{preview.text}</pre>
            </div>
        }
        .into_any()
    });

    view! {
        <div>
            {row_body}
            {action_notice}
            {preview_view}
        </div>
    }
    .into_any()
}

#[inline(never)]
fn artifact_delete_dialog(
    open: RwSignal<bool>,
    target: RwSignal<Option<DeleteTarget>>,
    rows: RwSignal<Vec<ArtifactRowEntry>>,
) -> AnyView {
    let i18n = use_i18n();
    #[cfg(target_arch = "wasm32")]
    let local_confirmation = use_context::<crate::local_confirmation::LocalConfirmationControl>();

    let submit_delete = move |_| {
        let Some(current) = target.get_untracked() else {
            return;
        };
        if current.phase == DeleteDialogPhase::Submitting {
            return;
        }
        let artifact_id = current.artifact_id.clone();
        let tid = current.thread_id.clone();
        let rid = current.run_id.clone();
        target.update(|slot| {
            if let Some(t) = slot.as_mut()
                && t.artifact_id == artifact_id
            {
                t.phase = DeleteDialogPhase::Submitting;
            }
        });
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = delete_artifact(artifact_id.clone()).await;
            match result {
                Ok(receipt) if receipt.state == ArtifactDeletionState::Deleted => {
                    let _ = rows.try_update(|list| {
                        if let Some(row) = list.iter_mut().find(|item| item.id == artifact_id) {
                            row.content = RowContent::Gone(ArtifactGoneStatus::Deleted);
                            row.preview = None;
                            row.action_notice = None;
                        }
                    });
                    let _ = open.try_set(false);
                    let _ = target.try_set(None);
                }
                Ok(receipt) if receipt.state == ArtifactDeletionState::Pending => {
                    let _ = target.try_update(|slot| {
                        if let Some(t) = slot.as_mut()
                            && t.artifact_id == artifact_id
                        {
                            t.phase = DeleteDialogPhase::Pending;
                        }
                    });
                }
                Err(ArtifactDeleteError::LocalConfirmationRequired) => {
                    let _ = target.try_update(|slot| {
                        if let Some(t) = slot.as_mut()
                            && t.artifact_id == artifact_id
                        {
                            t.phase = DeleteDialogPhase::NeedsConfirmation;
                        }
                    });
                    if let Some(control) = local_confirmation {
                        control.prompt();
                    }
                }
                Err(ArtifactDeleteError::Conflict) => {
                    let reread = get_run_artifact_metadata(artifact_id.clone(), tid, rid).await;
                    if let Err(MetadataError::Gone(status)) = reread {
                        let _ = rows.try_update(|list| {
                            if let Some(row) = list.iter_mut().find(|item| item.id == artifact_id) {
                                row.content = RowContent::Gone(status);
                                row.preview = None;
                                row.action_notice = None;
                            }
                        });
                        let _ = open.try_set(false);
                        let _ = target.try_set(None);
                    } else {
                        let _ = target.try_update(|slot| {
                            if let Some(t) = slot.as_mut()
                                && t.artifact_id == artifact_id
                            {
                                t.phase = DeleteDialogPhase::Conflict;
                            }
                        });
                    }
                }
                Err(ArtifactDeleteError::Unavailable) => {
                    let _ = target.try_update(|slot| {
                        if let Some(t) = slot.as_mut()
                            && t.artifact_id == artifact_id
                        {
                            t.phase = DeleteDialogPhase::Unavailable;
                        }
                    });
                }
                _ => {
                    let _ = target.try_update(|slot| {
                        if let Some(t) = slot.as_mut()
                            && t.artifact_id == artifact_id
                        {
                            t.phase = DeleteDialogPhase::Failed;
                        }
                    });
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (tid, rid, rows);
        }
    };

    let busy = Signal::derive(move || {
        target.with(|t| {
            t.as_ref()
                .is_some_and(|t| t.phase == DeleteDialogPhase::Submitting)
        })
    });

    view! {
        <Dialog
            id="artifact-delete-dialog"
            open
            on_close=UnsyncCallback::new(move |_| target.set(None))
        >
            <DialogContent title=move || t_string!(i18n, artifacts.delete_dialog_title).to_owned()>
                <DialogBody>
                    {move || {
                        let _ = i18n.get_locale();
                        target.get().map(|current| {
                            let short_id = short_artifact_id(&current.artifact_id);
                            let injected = t_string!(i18n, artifacts.delete_disclosure_injected);
                            let logical = t_string!(i18n, artifacts.delete_disclosure_logical);
                            let notice = match current.phase {
                                DeleteDialogPhase::Confirm | DeleteDialogPhase::Submitting => None,
                                DeleteDialogPhase::Pending => Some(inline_notice(
                                    NoticeTone::Status,
                                    t_string!(i18n, artifacts.delete_pending),
                                )),
                                DeleteDialogPhase::NeedsConfirmation => Some(inline_notice(
                                    NoticeTone::Caution,
                                    t_string!(i18n, artifacts.delete_needs_confirmation),
                                )),
                                DeleteDialogPhase::Conflict => Some(inline_notice(
                                    NoticeTone::Caution,
                                    t_string!(i18n, artifacts.delete_conflict),
                                )),
                                DeleteDialogPhase::Unavailable => Some(inline_notice(
                                    NoticeTone::Caution,
                                    t_string!(i18n, artifacts.delete_unavailable),
                                )),
                                DeleteDialogPhase::Failed => Some(inline_notice(
                                    NoticeTone::Error,
                                    t_string!(i18n, artifacts.delete_failed),
                                )),
                            };
                            view! {
                                <p class="ob-page-intro"><code>{short_id}</code></p>
                                <p class="ob-page-intro">{injected}</p>
                                <p class="ob-page-intro">{logical}</p>
                                {notice}
                            }
                            .into_any()
                        })
                    }}
                </DialogBody>
                <DialogFooter>
                    <Button
                        variant=ButtonVariant::Chip
                        size=ButtonSize::Medium
                        disabled=busy
                        on_activate=move |_| open.set(false)
                    >
                        {move || t_string!(i18n, common.cancel).to_owned()}
                    </Button>
                    <Button
                        variant=ButtonVariant::DangerText
                        size=ButtonSize::Medium
                        disabled=busy
                        loading=busy
                        on_activate=submit_delete
                    >
                        {move || {
                            let phase = target.with(|t| t.as_ref().map(|t| t.phase));
                            if phase == Some(DeleteDialogPhase::Pending) {
                                t_string!(i18n, artifacts.delete_continue).to_owned()
                            } else {
                                t_string!(i18n, artifacts.delete_confirm).to_owned()
                            }
                        }}
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    }
    .into_any()
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn trigger_web_download(
    chunks: Vec<Vec<u8>>,
    media_type: &str,
    artifact_id: &str,
) -> Result<(), ()> {
    use wasm_bindgen::{JsCast as _, closure::Closure};

    let parts = js_sys::Array::new();
    for chunk in chunks {
        parts.push(&js_sys::Uint8Array::from(chunk.as_slice()));
    }
    let options = web_sys::BlobPropertyBag::new();
    options.set_type(media_type);
    let blob =
        web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &options).map_err(|_| ())?;
    let url = web_sys::Url::create_object_url_with_blob(&blob).map_err(|_| ())?;
    let window = web_sys::window().ok_or(())?;
    let document = window.document().ok_or(())?;
    let anchor = document.create_element("a").map_err(|_| ())?;
    let filename = download_filename(artifact_id, media_type);
    anchor.set_attribute("href", &url).map_err(|_| ())?;
    anchor
        .set_attribute("download", &filename)
        .map_err(|_| ())?;
    anchor.set_attribute("rel", "external").map_err(|_| ())?;
    let html_anchor = anchor.dyn_into::<web_sys::HtmlElement>().map_err(|_| ())?;
    html_anchor.click();
    // Defer URL revocation so Safari/Firefox and large blobs finish starting the download.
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

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::{
        artifacts::ArtifactWorkspace,
        ids::{DeploymentId, TenantId},
    };

    fn sample_record(retention_class: ArtifactRetentionClass) -> ArtifactRecordMetadata {
        ArtifactRecordMetadata {
            artifact_id: "019a7778-abcd-7abc-8abc-0123456789ac".into(),
            deployment_id: DeploymentId::new("dep"),
            tenant_id: TenantId::new("ten"),
            dataset_id: "ds".into(),
            owner_actor_id: ActorId::new("owner-1"),
            workspace: ArtifactWorkspace::Thread {
                id: "019a7778-abcd-7abc-8abc-0123456789ab".into(),
            },
            source_thread_id: ThreadId::new("019a7778-abcd-7abc-8abc-0123456789ab"),
            source_run_id: RunId::new("run-1"),
            source_call_seq: None,
            source_attempt_seq: None,
            media_type: "text/plain; charset=utf-8".into(),
            byte_length: 2048,
            sha256: "a".repeat(64),
            retention_class,
            saved_by: (retention_class == ArtifactRetentionClass::ExplicitSaved)
                .then(|| ActorId::new("owner-1")),
            saved_at: (retention_class == ArtifactRetentionClass::ExplicitSaved)
                .then_some(time::OffsetDateTime::UNIX_EPOCH),
        }
    }

    #[test]
    fn web_allows_download_and_desktop_suppresses_fake_download() {
        assert!(artifact_download_available(false));
        assert!(!artifact_download_available(true));
    }

    #[test]
    fn delete_eligibility_requires_explicit_saved_and_matching_owner() {
        let saved = sample_record(ArtifactRetentionClass::ExplicitSaved);
        let run_out = sample_record(ArtifactRetentionClass::RunOutput);
        let owner = ActorId::new("owner-1");
        let other = ActorId::new("other-2");
        assert!(can_delete_artifact(&saved, Some(&owner)));
        assert!(!can_delete_artifact(&saved, Some(&other)));
        assert!(!can_delete_artifact(&saved, None));
        assert!(!can_delete_artifact(&run_out, Some(&owner)));
    }

    #[test]
    fn formatting_and_download_filenames_are_clean_and_bounded() {
        assert_eq!(
            short_artifact_id("019a7778-abcd-7abc-8abc-0123456789ac"),
            "019a7778…89ac"
        );
        assert_eq!(format_byte_length(512), "512 B");
        assert_eq!(format_byte_length(2048), "2.0 KiB");
        assert_eq!(
            download_filename(
                "019a7778-abcd-7abc-8abc-0123456789ac",
                "application/json; charset=utf-8"
            ),
            "artifact-019a7778-abc.json"
        );
    }

    #[test]
    fn streaming_text_growth_keeps_run_scope_and_fetch_key_deduplicated() {
        let tid = ThreadId::new("019a7778-abcd-7abc-8abc-0123456789ab");
        let rid = RunId::new("run-stream-1");
        let mut obs = RunObservation::running(rid.clone(), String::new());

        let s0 = project_run_scope(Some(&obs));
        assert_eq!(s0, Some((rid.clone(), false)));

        // Initial active load fetches once.
        let (tracker, tr) = plan_fetch_transition(
            &FetchTracker::default(),
            true,
            Some(&tid),
            s0.as_ref(),
            0,
            0,
        );
        assert_eq!(tr, FetchTransition::Fetch { clear_rows: true });

        // Repeated SemanticChunk token appends do not change run_scope or trigger any refetch.
        for chunk in ["Hel", "lo ", "world"] {
            obs.text.push_str(chunk);
            let sn = project_run_scope(Some(&obs));
            assert_eq!(sn, s0);
            let (next, tr) = plan_fetch_transition(&tracker, true, Some(&tid), sn.as_ref(), 0, 0);
            assert_eq!(tr, FetchTransition::Noop);
            assert_eq!(next, tracker);
        }

        // Switching away and back on the same unchanged scope does not clear or refetch.
        let (hidden, tr_hide) =
            plan_fetch_transition(&tracker, false, Some(&tid), s0.as_ref(), 0, 0);
        assert_eq!(tr_hide, FetchTransition::Noop);
        let (shown, tr_show) = plan_fetch_transition(&hidden, true, Some(&tid), s0.as_ref(), 0, 0);
        assert_eq!(tr_show, FetchTransition::Noop);
        assert_eq!(shown, tracker);

        // Transitioning Running -> Succeeded changes run_scope once and triggers 1-shot refetch.
        obs.phase = OutputPhase::Succeeded;
        let s_done = project_run_scope(Some(&obs));
        assert_eq!(s_done, Some((rid, true)));
        let (done_tracker, tr_done) =
            plan_fetch_transition(&shown, true, Some(&tid), s_done.as_ref(), 0, 0);
        assert_eq!(tr_done, FetchTransition::Fetch { clear_rows: false });

        // Stable terminal state does not refetch again until catalog or manual revision bumps.
        let (_, tr_idle) =
            plan_fetch_transition(&done_tracker, true, Some(&tid), s_done.as_ref(), 0, 0);
        assert_eq!(tr_idle, FetchTransition::Noop);
        let (_, tr_saved) =
            plan_fetch_transition(&done_tracker, true, Some(&tid), s_done.as_ref(), 1, 0);
        assert_eq!(tr_saved, FetchTransition::Fetch { clear_rows: false });

        // Clearing thread/run clears state and bumps generation once.
        let (cleared, tr_clear) = plan_fetch_transition(&done_tracker, true, None, None, 1, 0);
        assert_eq!(tr_clear, FetchTransition::ClearOnly);
        assert_eq!(cleared, FetchTracker::default());
        let (_, tr_still_empty) = plan_fetch_transition(&cleared, true, None, None, 1, 0);
        assert_eq!(tr_still_empty, FetchTransition::Noop);
    }
}
