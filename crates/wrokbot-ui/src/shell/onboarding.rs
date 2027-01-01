//! Desktop 5-state solid-background `WorkspaceLoginGate` and manual-entry 3-step setup guide
//! (`UI spec v5.3` §7.1a).
//!
//! Zero DB migrations, zero `app_data_root` files, zero `openmybot-bootstrap.mjs` edits, solid
//! opaque surface (no translucent glass), and zero automatic OS permission prompts
//! (`OS_PROMPTS_COUNT = 0`).
//! `WorkspaceLoginGate` replaces cold-start automatic modal popups on Desktop Local while keeping
//! Server Web on `/sign` and preserving manual `(i)` / `/settings` re-entry to the 3-step guide.

use leptos::prelude::*;
use leptos_router::hooks::use_location;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::account_bridge::{
    AccountBridgeConnection, AccountBridgeConnectionState, AccountBridgeModelCatalogEntry,
};
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::native_control::NativeAccessibilityPermissionState;
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilityEntry, RuntimeCapabilityId, RuntimeCapabilityReasonCode,
    RuntimeCapabilityState,
};
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::sdk_gateway_login::{
    SdkGatewayConnectionList, SdkGatewayConnectionSummary,
};
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::sdk_gateway_login::{SdkGatewayLogin, SdkGatewayLoginState};

use crate::api::desktop_transport::is_tauri_host;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_sdk_gateway_login, cancel_sdk_gateway_login, get_sdk_gateway_login,
    list_account_bridge_connections, list_all_account_bridge_model_catalog,
    list_sdk_gateway_connections,
};
use crate::features::computer::native::{
    NativeSurfacePolicy, native_capability_reason_text, native_surface_policy,
};
#[cfg(target_arch = "wasm32")]
use crate::features::settings::models::sdk_gateway::{
    LOGIN_POLL_FAST_MS, LOGIN_POLL_WAITING_MS, LoginPollGate, PollDecision,
    install_login_resume_wake, poll_step_decision, trigger_sdk_gateway_prewarm,
};
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
#[cfg(target_arch = "wasm32")]
use crate::local_confirmation::LocalConfirmationControl;
#[cfg(target_arch = "wasm32")]
use crate::primitives::timing::schedule_timeout;
use crate::primitives::{
    Badge, BadgeTone, BrandMark, BrandWordmark, Dialog, DialogBody, DialogContent, DialogFooter,
    IconSize, IconView, Notice, NoticePresentation, NoticeTone,
};
use crate::runtime_capabilities::{
    HomeModelReadiness, RuntimeCapabilitiesDirectory, RuntimeCapabilitiesStatus,
    SourceSurfacePolicy, capability_reason_text, source_surface_policy,
};
#[cfg(any(target_arch = "wasm32", test))]
use crate::shell::app_sidebar::account::gateway_connection_operable;
#[cfg(target_arch = "wasm32")]
use crate::shell::app_sidebar::account::{
    CardLoginNotice, ShellAccount, card_login_error_notice, primary_gateway_connection,
    should_clear_card_login_on_cancel, split_profile_summary,
};

/// Anti-flash blank solid surface duration (ms) while Desktop startup checks model sources.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const WORKSPACE_GATE_ANTI_FLASH_MS: i32 = 400;

/// Route exemption for `WorkspaceLoginGate` (`UI spec v5.3` §7.1a): visiting `/settings/models`
/// (or its subpaths) always reveals the configuration page without recording a `skipped` mark.
#[must_use]
pub(crate) fn is_login_gate_exempt_route(pathname: &str) -> bool {
    pathname == "/settings/models" || pathname.starts_with("/settings/models/")
}

/// Observed probe state for SDK Gateway connections when capabilities need disambiguation.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SdkGateProbe {
    /// No probe required for the current capability state.
    NotNeeded,
    /// Probe request in flight.
    Loading,
    /// Fetch failed or returned `truncated == true` with zero operable rows in the first page.
    IncompleteOrFailed,
    /// Confirmed at least one operable connection (`Ready && enabled && !needs_login`).
    HasOperable,
    /// Confirmed zero operable connections (`has_inoperable` true if expired/disabled rows exist).
    NoneOperable { has_inoperable: bool },
}

/// Observed probe state for Account Bridge connections and catalog when capabilities are
/// `AccountBridgeSourceUnproven` or `ProviderUnproven`.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BridgeGateProbe {
    /// No probe required for the current capability state.
    NotNeeded,
    /// Probe request in flight.
    Loading,
    /// Connection or catalog fetch failed.
    Failed,
    /// Confirmed zero operable bridge connections.
    NoneOperable,
    /// Confirmed `>= 1` operable bridge connection, but 0 matching `enabled && !retired` models.
    OperableEmptyCatalog,
    /// Confirmed `>= 1` operable bridge connection AND `>= 1` matching `enabled && !retired` model.
    OperableWithModels,
}

/// Pure input snapshot for classifying the Desktop 5-state `WorkspaceLoginGate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WorkspaceGateInputs {
    pub(crate) is_desktop: bool,
    pub(crate) route_exempt: bool,
    pub(crate) skipped: bool,
    pub(crate) unlocked_once: bool,
    pub(crate) enrolled_syncing_hint: bool,
    pub(crate) caps_status: RuntimeCapabilitiesStatus,
    pub(crate) selection_v2: Option<RuntimeCapabilityEntry>,
    pub(crate) custom: Option<RuntimeCapabilityEntry>,
    pub(crate) sdk_gateway: Option<RuntimeCapabilityEntry>,
    pub(crate) account_bridge: Option<RuntimeCapabilityEntry>,
    pub(crate) sdk_probe: SdkGateProbe,
    pub(crate) bridge_probe: BridgeGateProbe,
}

/// Closed 5-state classification for Desktop `WorkspaceLoginGate` (`UI spec v5.3` §7.1a).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkspaceLoginGateState {
    /// State 1a: capability or source probe in flight (first 400ms renders solid anti-flash shell).
    UnknownLoading,
    /// State 1b: capability/source read failed or list was truncated without finding an operable source.
    UnknownError,
    /// State 2: confirmed zero operable connections, zero usable custom sources, and not skipped.
    LoginRequired {
        has_expired_sdk: bool,
        sdk_interactive: bool,
    },
    /// State 3: operable SDK or Account Bridge connection exists with an empty catalog.
    /// Full-screen login gate unlocks immediately; workspace shows a non-blocking syncing banner.
    ConnectedCatalogSyncing { sdk_syncing: bool },
    /// State 4: only `AccountBridgeSourceUnproven` has an operable connection with `>= 1`
    /// `enabled && !retired` catalog entry; unlocks workspace as unproven-candidate ready.
    BridgeUnprovenCandidate,
    /// State 5: at least one source is Ready, OR Web/Server host, OR route-exempt, OR skipped.
    Ready,
}

impl WorkspaceLoginGateState {
    /// True while the full-screen opaque gate blocks the underlying shell.
    #[must_use]
    pub(crate) const fn is_blocking(self) -> bool {
        matches!(
            self,
            Self::UnknownLoading | Self::UnknownError | Self::LoginRequired { .. }
        )
    }
}

/// True iff `sdk_gateway` capability requires probing `GET /api/me/sdk-gateway-connections`.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn needs_sdk_probe(entry: Option<RuntimeCapabilityEntry>) -> bool {
    match entry {
        Some(cap) => matches!(
            (cap.state(), cap.reason_code()),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderUnproven
                    | RuntimeCapabilityReasonCode::ProviderExpired
                    | RuntimeCapabilityReasonCode::ProviderDisconnected
            )
        ),
        None => false,
    }
}

/// True iff `account_bridge` capability requires probing connections & catalog.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn needs_bridge_probe(entry: Option<RuntimeCapabilityEntry>) -> bool {
    match entry {
        Some(cap) => matches!(
            (cap.state(), cap.reason_code()),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven
                    | RuntimeCapabilityReasonCode::ProviderUnproven
                    | RuntimeCapabilityReasonCode::ProviderExpired
                    | RuntimeCapabilityReasonCode::ProviderDisconnected
            )
        ),
        None => false,
    }
}

/// Classify a fetched `SdkGatewayConnectionList` without ever misclassifying truncated pages as 0.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn sdk_connection_probe_from_list(list: &SdkGatewayConnectionList) -> SdkGateProbe {
    if list.connections.iter().any(gateway_connection_operable) {
        SdkGateProbe::HasOperable
    } else if list.truncated {
        SdkGateProbe::IncompleteOrFailed
    } else {
        SdkGateProbe::NoneOperable {
            has_inoperable: !list.connections.is_empty(),
        }
    }
}

/// True iff an Account Bridge connection is currently operable.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn bridge_connection_operable(conn: &AccountBridgeConnection) -> bool {
    conn.state == AccountBridgeConnectionState::Ready && conn.enabled && !conn.needs_login
}

/// True iff at least one `enabled && !retired` Account Bridge catalog entry belongs to an
/// operable bridge connection (`UI spec v5.3` §7.1a State 4).
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn bridge_catalog_has_active_model(
    connections: &[AccountBridgeConnection],
    entries: &[AccountBridgeModelCatalogEntry],
) -> bool {
    let operable_ids: Vec<&str> = connections
        .iter()
        .filter(|conn| bridge_connection_operable(conn))
        .map(|conn| conn.id.as_str())
        .collect();
    if operable_ids.is_empty() {
        return false;
    }
    entries.iter().any(|entry| {
        entry.enabled
            && !entry.retired
            && operable_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(&entry.connection_id))
    })
}

const fn is_entry_ready(entry: Option<RuntimeCapabilityEntry>) -> bool {
    match entry {
        Some(cap) => matches!(cap.state(), RuntimeCapabilityState::Ready),
        None => false,
    }
}

/// True iff at least one source is confirmed Ready or has an operable connection (used to verify
/// when stale `skipped` state clears on establishing a first connection).
#[cfg(test)]
#[must_use]
pub(crate) const fn has_any_operable_or_ready_source(inputs: &WorkspaceGateInputs) -> bool {
    is_entry_ready(inputs.selection_v2)
        || is_entry_ready(inputs.custom)
        || is_entry_ready(inputs.sdk_gateway)
        || is_entry_ready(inputs.account_bridge)
        || matches!(inputs.sdk_probe, SdkGateProbe::HasOperable)
        || matches!(
            inputs.bridge_probe,
            BridgeGateProbe::OperableEmptyCatalog | BridgeGateProbe::OperableWithModels
        )
}

const fn custom_is_confirmed_absent(entry: Option<RuntimeCapabilityEntry>) -> bool {
    match entry {
        Some(cap) => matches!(
            (cap.state(), cap.reason_code()),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing
                    | RuntimeCapabilityReasonCode::ConfigurationMissing
            ) | (RuntimeCapabilityState::Unsupported, _)
                | (RuntimeCapabilityState::PermissionRequired, _)
                | (
                    RuntimeCapabilityState::Unavailable,
                    RuntimeCapabilityReasonCode::ReleaseDependencyMissing
                        | RuntimeCapabilityReasonCode::ReleaseDependencyUnproven
                )
        ),
        None => false,
    }
}

/// Pure 5-state classifier for Desktop `WorkspaceLoginGate` (`UI spec v5.3` §7.1a).
#[must_use]
pub(crate) const fn classify_workspace_login_gate(
    inputs: &WorkspaceGateInputs,
) -> WorkspaceLoginGateState {
    if !inputs.is_desktop {
        return WorkspaceLoginGateState::Ready;
    }

    // State 5 fast path: any confirmed Ready source (including `ModelSelectionV2` for >24h active
    // catalogs or mixed ready+expired connections) unlocks immediately regardless of probes.
    if matches!(inputs.caps_status, RuntimeCapabilitiesStatus::Ready)
        && (is_entry_ready(inputs.selection_v2)
            || is_entry_ready(inputs.custom)
            || is_entry_ready(inputs.sdk_gateway)
            || is_entry_ready(inputs.account_bridge))
    {
        return WorkspaceLoginGateState::Ready;
    }

    // Smooth transition right after OAuth enrollment while capabilities & SDK probes settle.
    if inputs.enrolled_syncing_hint {
        return WorkspaceLoginGateState::ConnectedCatalogSyncing { sdk_syncing: true };
    }

    match inputs.caps_status {
        RuntimeCapabilitiesStatus::Idle | RuntimeCapabilitiesStatus::Loading => {
            if inputs.route_exempt || inputs.skipped || inputs.unlocked_once {
                return WorkspaceLoginGateState::Ready;
            }
            return WorkspaceLoginGateState::UnknownLoading;
        }
        RuntimeCapabilitiesStatus::Failed => {
            if inputs.route_exempt || inputs.skipped {
                return WorkspaceLoginGateState::Ready;
            }
            return WorkspaceLoginGateState::UnknownError;
        }
        RuntimeCapabilitiesStatus::Ready => {}
    }

    let mut any_loading = false;
    let mut any_error = !custom_is_confirmed_absent(inputs.custom);

    // Evaluate SDK Gateway source.
    let mut sdk_interactive = false;
    let mut has_expired_sdk = false;
    let mut sdk_syncing = false;
    match inputs.sdk_gateway {
        None => any_error = true,
        Some(cap) => match (cap.state(), cap.reason_code()) {
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing,
            ) => {
                sdk_interactive = true;
            }
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderUnproven
                | RuntimeCapabilityReasonCode::ProviderExpired
                | RuntimeCapabilityReasonCode::ProviderDisconnected,
            ) => {
                sdk_interactive = true;
                let cap_expired = matches!(
                    cap.reason_code(),
                    RuntimeCapabilityReasonCode::ProviderExpired
                        | RuntimeCapabilityReasonCode::ProviderDisconnected
                );
                match inputs.sdk_probe {
                    SdkGateProbe::NotNeeded | SdkGateProbe::Loading => any_loading = true,
                    SdkGateProbe::IncompleteOrFailed => any_error = true,
                    SdkGateProbe::HasOperable => sdk_syncing = true,
                    SdkGateProbe::NoneOperable { has_inoperable } => {
                        has_expired_sdk = has_inoperable || cap_expired;
                    }
                }
            }
            (RuntimeCapabilityState::Unsupported, _)
            | (RuntimeCapabilityState::PermissionRequired, _)
            | (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ReleaseDependencyMissing
                | RuntimeCapabilityReasonCode::ReleaseDependencyUnproven
                | RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked,
            ) => {}
            _ => any_error = true,
        },
    }

    // Evaluate Account Bridge source.
    let mut bridge_unproven_candidate = false;
    let mut bridge_ready_catalog = false;
    let mut bridge_syncing = false;
    match inputs.account_bridge {
        None => any_error = true,
        Some(cap) => match (cap.state(), cap.reason_code()) {
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
            ) => match inputs.bridge_probe {
                BridgeGateProbe::NotNeeded | BridgeGateProbe::Loading => any_loading = true,
                BridgeGateProbe::Failed => any_error = true,
                BridgeGateProbe::OperableWithModels => bridge_unproven_candidate = true,
                BridgeGateProbe::OperableEmptyCatalog => bridge_syncing = true,
                BridgeGateProbe::NoneOperable => {}
            },
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderUnproven
                | RuntimeCapabilityReasonCode::ProviderExpired
                | RuntimeCapabilityReasonCode::ProviderDisconnected,
            ) => match inputs.bridge_probe {
                BridgeGateProbe::NotNeeded | BridgeGateProbe::Loading => any_loading = true,
                BridgeGateProbe::Failed => any_error = true,
                BridgeGateProbe::OperableWithModels => bridge_ready_catalog = true,
                BridgeGateProbe::OperableEmptyCatalog => bridge_syncing = true,
                BridgeGateProbe::NoneOperable => {}
            },
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing,
            )
            | (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked
                | RuntimeCapabilityReasonCode::ReleaseDependencyMissing
                | RuntimeCapabilityReasonCode::ReleaseDependencyUnproven,
            )
            | (RuntimeCapabilityState::Unsupported, _)
            | (RuntimeCapabilityState::PermissionRequired, _) => {}
            _ => any_error = true,
        },
    }

    if bridge_ready_catalog {
        return WorkspaceLoginGateState::Ready;
    }
    if bridge_unproven_candidate {
        return WorkspaceLoginGateState::BridgeUnprovenCandidate;
    }
    if sdk_syncing || bridge_syncing {
        return WorkspaceLoginGateState::ConnectedCatalogSyncing { sdk_syncing };
    }
    if inputs.route_exempt || inputs.skipped {
        return WorkspaceLoginGateState::Ready;
    }
    if any_loading {
        if inputs.unlocked_once {
            return WorkspaceLoginGateState::Ready;
        }
        return WorkspaceLoginGateState::UnknownLoading;
    }
    if any_error {
        return WorkspaceLoginGateState::UnknownError;
    }
    WorkspaceLoginGateState::LoginRequired {
        has_expired_sdk,
        sdk_interactive,
    }
}

/// Mount-scoped reactive state for Desktop `WorkspaceLoginGate` and `WorkspaceSyncBanner`.
#[derive(Clone, Copy)]
pub(crate) struct WorkspaceLoginGateControl {
    skipped: RwSignal<bool>,
    unlocked_once: RwSignal<bool>,
    anti_flash_elapsed: RwSignal<bool>,
    enrolled_syncing_hint: RwSignal<bool>,
    sdk_probe: RwSignal<SdkGateProbe>,
    bridge_probe: RwSignal<BridgeGateProbe>,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    probe_epoch: RwSignal<u64>,
    recheck_trigger: RwSignal<u64>,
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn sync_unlocked_after_probes(
    control: WorkspaceLoginGateControl,
    sdk: Option<RuntimeCapabilityEntry>,
    bridge: Option<RuntimeCapabilityEntry>,
) {
    let sdk_probe = control
        .sdk_probe
        .try_get_untracked()
        .unwrap_or(SdkGateProbe::NotNeeded);
    let bridge_probe = control
        .bridge_probe
        .try_get_untracked()
        .unwrap_or(BridgeGateProbe::NotNeeded);
    if matches!(sdk_probe, SdkGateProbe::HasOperable)
        || matches!(
            bridge_probe,
            BridgeGateProbe::OperableEmptyCatalog | BridgeGateProbe::OperableWithModels
        )
    {
        _ = control.unlocked_once.try_set(true);
        _ = control.skipped.try_set(false);
        return;
    }
    let sdk_settled = !needs_sdk_probe(sdk)
        || !matches!(sdk_probe, SdkGateProbe::NotNeeded | SdkGateProbe::Loading);
    let bridge_settled = !needs_bridge_probe(bridge)
        || !matches!(
            bridge_probe,
            BridgeGateProbe::NotNeeded | BridgeGateProbe::Loading
        );
    if sdk_settled && bridge_settled {
        _ = control.unlocked_once.try_set(false);
    }
}

impl WorkspaceLoginGateControl {
    /// Provide the mount-scoped login gate controller inside `AppLayout`.
    pub(crate) fn provide() -> Self {
        let control = Self {
            skipped: RwSignal::new(false),
            unlocked_once: RwSignal::new(false),
            anti_flash_elapsed: RwSignal::new(false),
            enrolled_syncing_hint: RwSignal::new(false),
            sdk_probe: RwSignal::new(SdkGateProbe::NotNeeded),
            bridge_probe: RwSignal::new(BridgeGateProbe::NotNeeded),
            probe_epoch: RwSignal::new(0),
            recheck_trigger: RwSignal::new(0),
        };
        provide_context(control);

        #[cfg(target_arch = "wasm32")]
        if is_tauri_host() {
            let caps = use_context::<RuntimeCapabilitiesDirectory>();
            let account = use_context::<ShellAccount>();
            let last_principal = RwSignal::new(None::<String>);

            schedule_timeout(WORKSPACE_GATE_ANTI_FLASH_MS, move || {
                _ = control.anti_flash_elapsed.try_set(true);
            });

            // Clear mount-scoped skip/unlock state ONLY on sign-out or owner principal switch;
            // initial `None -> Some(user)` hydration records the principal without resetting state.
            if let Some(account) = account {
                Effect::new(move |_| {
                    let next_principal = account
                        .current_user
                        .get()
                        .map(|user| user.id.as_str().to_owned());
                    let prev = last_principal.get_untracked();
                    match (prev, next_principal) {
                        (None, Some(initial)) => {
                            last_principal.set(Some(initial));
                        }
                        (Some(prev_id), Some(next_id)) if prev_id != next_id => {
                            last_principal.set(Some(next_id));
                            control.skipped.set(false);
                            control.unlocked_once.set(false);
                            control.enrolled_syncing_hint.set(false);
                            control.recheck_trigger.update(|n| *n = n.saturating_add(1));
                        }
                        (Some(_), None) => {
                            last_principal.set(None);
                            control.skipped.set(false);
                            control.unlocked_once.set(false);
                            control.enrolled_syncing_hint.set(false);
                            control.recheck_trigger.update(|n| *n = n.saturating_add(1));
                        }
                        _ => {}
                    }
                });
            }

            // Probe SDK/Bridge only when capabilities need disambiguation; clear `skipped` once
            // any source is established so later disconnecting the last source returns cleanly.
            if let Some(caps) = caps {
                Effect::new(move |_| {
                    let status = caps.status.get();
                    let _catalog_epoch = caps.v2_catalog_epoch.get();
                    let _recheck = control.recheck_trigger.get();
                    let selection_v2 = caps.entry(RuntimeCapabilityId::ModelSelectionV2);
                    let custom = caps.entry(RuntimeCapabilityId::ModelCustomV1);
                    let sdk = caps.entry(RuntimeCapabilityId::ModelSdkGateway);
                    let bridge = caps.entry(RuntimeCapabilityId::ModelAccountBridge);

                    if !matches!(status, RuntimeCapabilitiesStatus::Ready) {
                        if matches!(status, RuntimeCapabilitiesStatus::Failed) {
                            control.enrolled_syncing_hint.set(false);
                        }
                        return;
                    }

                    if is_entry_ready(selection_v2)
                        || is_entry_ready(custom)
                        || is_entry_ready(sdk)
                        || is_entry_ready(bridge)
                    {
                        control.probe_epoch.update(|e| *e = e.saturating_add(1));
                        control.sdk_probe.set(SdkGateProbe::NotNeeded);
                        control.bridge_probe.set(BridgeGateProbe::NotNeeded);
                        control.enrolled_syncing_hint.set(false);
                        control.skipped.set(false);
                        control.unlocked_once.set(true);
                        return;
                    }

                    let epoch = control.probe_epoch.get_untracked().saturating_add(1);
                    control.probe_epoch.set(epoch);
                    let run_sdk = needs_sdk_probe(sdk);
                    let run_bridge = needs_bridge_probe(bridge);

                    if run_sdk {
                        control.sdk_probe.set(SdkGateProbe::Loading);
                        leptos::task::spawn_local(async move {
                            let result = list_sdk_gateway_connections().await;
                            if control.probe_epoch.try_get_untracked() != Some(epoch) {
                                return;
                            }
                            let next = match &result {
                                Ok(list) => sdk_connection_probe_from_list(list),
                                Err(_) => SdkGateProbe::IncompleteOrFailed,
                            };
                            if next == SdkGateProbe::HasOperable
                                && let Ok(list) = &result
                            {
                                caps.maybe_auto_refresh_sdk_gateway_connections(&list.connections);
                            }
                            _ = control.sdk_probe.try_set(next);
                            _ = control.enrolled_syncing_hint.try_set(false);
                            sync_unlocked_after_probes(control, sdk, bridge);
                        });
                    } else {
                        control.sdk_probe.set(SdkGateProbe::NotNeeded);
                        control.enrolled_syncing_hint.set(false);
                    }

                    if run_bridge {
                        control.bridge_probe.set(BridgeGateProbe::Loading);
                        leptos::task::spawn_local(async move {
                            let next = match list_account_bridge_connections().await {
                                Err(_) => BridgeGateProbe::Failed,
                                Ok(list) => {
                                    if !list.connections.iter().any(bridge_connection_operable) {
                                        BridgeGateProbe::NoneOperable
                                    } else {
                                        match list_all_account_bridge_model_catalog().await {
                                            Err(_) => BridgeGateProbe::Failed,
                                            Ok(entries) => {
                                                if bridge_catalog_has_active_model(
                                                    &list.connections,
                                                    &entries,
                                                ) {
                                                    BridgeGateProbe::OperableWithModels
                                                } else {
                                                    BridgeGateProbe::OperableEmptyCatalog
                                                }
                                            }
                                        }
                                    }
                                }
                            };
                            if control.probe_epoch.try_get_untracked() != Some(epoch) {
                                return;
                            }
                            _ = control.bridge_probe.try_set(next);
                            sync_unlocked_after_probes(control, sdk, bridge);
                        });
                    } else {
                        control.bridge_probe.set(BridgeGateProbe::NotNeeded);
                    }

                    if !run_sdk && !run_bridge {
                        sync_unlocked_after_probes(control, sdk, bridge);
                    }
                });
            }
        }

        control
    }

    pub(crate) fn skip(self) {
        self.skipped.try_set(true);
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn mark_enrolled_syncing(self) {
        self.skipped.try_set(false);
        self.unlocked_once.try_set(true);
        self.enrolled_syncing_hint.try_set(true);
    }

    pub(crate) fn retry(self, caps: Option<RuntimeCapabilitiesDirectory>) {
        self.recheck_trigger
            .try_update(|n| *n = n.saturating_add(1));
        if let Some(dir) = caps {
            dir.reload();
        }
    }

    pub(crate) fn current_state(
        self,
        pathname: &str,
        caps: Option<RuntimeCapabilitiesDirectory>,
    ) -> WorkspaceLoginGateState {
        let inputs = WorkspaceGateInputs {
            is_desktop: is_tauri_host(),
            route_exempt: is_login_gate_exempt_route(pathname),
            skipped: self.skipped.get(),
            unlocked_once: self.unlocked_once.get(),
            enrolled_syncing_hint: self.enrolled_syncing_hint.get(),
            caps_status: caps.map_or(RuntimeCapabilitiesStatus::Loading, |dir| dir.status.get()),
            selection_v2: caps.and_then(|dir| dir.entry(RuntimeCapabilityId::ModelSelectionV2)),
            custom: caps.and_then(|dir| dir.entry(RuntimeCapabilityId::ModelCustomV1)),
            sdk_gateway: caps.and_then(|dir| dir.entry(RuntimeCapabilityId::ModelSdkGateway)),
            account_bridge: caps.and_then(|dir| dir.entry(RuntimeCapabilityId::ModelAccountBridge)),
            sdk_probe: self.sdk_probe.get(),
            bridge_probe: self.bridge_probe.get(),
        };
        classify_workspace_login_gate(&inputs)
    }
}

pub(crate) fn use_workspace_login_gate() -> Option<WorkspaceLoginGateControl> {
    use_context::<WorkspaceLoginGateControl>()
}

/// Shared non-generic SDK login session state used by both `WorkspaceLoginGate` and `OnboardingBody`
/// to avoid duplicate polling chains and WASM monomorphization bloat.
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
struct SdkLoginSession {
    login_busy: RwSignal<bool>,
    active_login: RwSignal<Option<SdkGatewayLogin>>,
    login_notice: RwSignal<Option<CardLoginNotice>>,
    poll_epoch: RwSignal<u64>,
    poll_gate: LoginPollGate,
    caps: Option<RuntimeCapabilitiesDirectory>,
    local_confirmation: Option<LocalConfirmationControl>,
    on_enrolled_syncing: Option<WorkspaceLoginGateControl>,
    on_connections_refreshed: Option<RwSignal<Vec<SdkGatewayConnectionSummary>>>,
}

#[cfg(target_arch = "wasm32")]
impl SdkLoginSession {
    #[inline(never)]
    fn new(
        caps: Option<RuntimeCapabilitiesDirectory>,
        local_confirmation: Option<LocalConfirmationControl>,
        on_enrolled_syncing: Option<WorkspaceLoginGateControl>,
        on_connections_refreshed: Option<RwSignal<Vec<SdkGatewayConnectionSummary>>>,
    ) -> Self {
        let session = Self {
            login_busy: RwSignal::new(false),
            active_login: RwSignal::new(None),
            login_notice: RwSignal::new(None),
            poll_epoch: RwSignal::new(0),
            poll_gate: LoginPollGate::new(),
            caps,
            local_confirmation,
            on_enrolled_syncing,
            on_connections_refreshed,
        };

        if let Some(control) = local_confirmation {
            Effect::new(move |previous: Option<u64>| {
                let current = control.confirmed_epoch().get();
                if previous.is_some()
                    && previous != Some(current)
                    && session.login_notice.get_untracked()
                        == Some(CardLoginNotice::LocalConfirmationNeeded)
                {
                    _ = session.login_notice.try_set(None);
                }
                current
            });
        }

        on_cleanup(move || {
            session.poll_epoch.try_update(|e| *e = e.saturating_add(1));
            session.poll_gate.reset();
        });

        install_login_resume_wake(
            Signal::derive(move || session.active_login.get().is_some()),
            UnsyncCallback::new(move |()| {
                let Some(login) = session.active_login.try_get_untracked().flatten() else {
                    return;
                };
                let Some(epoch) = session.poll_epoch.try_get_untracked() else {
                    return;
                };
                session.poll_step(login.login_id, epoch, false);
            }),
        );

        session
    }

    #[inline(never)]
    fn finalize_enrolled(self, enrolled_id: String) {
        if let Some(gate) = self.on_enrolled_syncing {
            gate.mark_enrolled_syncing();
        }
        leptos::task::spawn_local(async move {
            let mut enrolled_rev = None;
            if let Ok(list) = list_sdk_gateway_connections().await {
                enrolled_rev = list
                    .connections
                    .iter()
                    .find(|row| {
                        row.connection_id.eq_ignore_ascii_case(&enrolled_id)
                            && gateway_connection_operable(row)
                    })
                    .map(|row| row.revision);
                if let Some(conns) = self.on_connections_refreshed {
                    _ = conns.try_set(list.connections);
                }
            }
            if let Some(dir) = self.caps {
                dir.record_sdk_gateway_enrolled_syncing(enrolled_id, enrolled_rev);
            }
        });
    }

    #[inline(never)]
    fn schedule_poll(self, delay_ms: i32, login_id: String, expected_epoch: u64) {
        let Some(timer_gen) = self.poll_gate.next_timer_generation() else {
            return;
        };
        schedule_timeout(delay_ms, move || {
            if !self.poll_gate.is_timer_current(timer_gen) {
                return;
            }
            self.poll_step(login_id, expected_epoch, false);
        });
    }

    #[inline(never)]
    fn poll_step(self, login_id: String, expected_epoch: u64, final_poll_done: bool) {
        if self.poll_epoch.try_get_untracked() != Some(expected_epoch) {
            return;
        }
        let still_active = self
            .active_login
            .try_get_untracked()
            .flatten()
            .is_some_and(|cur| cur.login_id == login_id && !cur.state.is_terminal());
        if !still_active || !self.poll_gate.try_begin() {
            return;
        }
        leptos::task::spawn_local(async move {
            let result = get_sdk_gateway_login(&login_id).await;
            let wake_again = self.poll_gate.finish_and_take_wake();
            if self.poll_epoch.try_get_untracked() != Some(expected_epoch) {
                return;
            }
            match result {
                Ok(snapshot) => {
                    let now_ms = js_sys::Date::now();
                    match poll_step_decision(&snapshot, now_ms, final_poll_done) {
                        PollDecision::ScheduleNext(delay_ms) => {
                            _ = self.active_login.try_set(Some(snapshot));
                            if self.poll_epoch.try_get_untracked() == Some(expected_epoch) {
                                if wake_again {
                                    self.poll_step(login_id, expected_epoch, false);
                                } else {
                                    self.schedule_poll(delay_ms, login_id, expected_epoch);
                                }
                            }
                        }
                        PollDecision::FinalPoll => {
                            _ = self.active_login.try_set(Some(snapshot));
                            self.poll_step(login_id, expected_epoch, true);
                        }
                        PollDecision::StopTimedOut => {
                            self.poll_epoch.try_update(|e| *e = e.saturating_add(1));
                            self.poll_gate.reset();
                            _ = self.active_login.try_set(None);
                            _ = self.login_notice.try_set(Some(CardLoginNotice::State(
                                SdkGatewayLoginState::Expired,
                            )));
                            if let Some(dir) = self.caps {
                                dir.reload();
                            }
                        }
                        PollDecision::Stop(terminal) => {
                            self.poll_epoch.try_update(|e| *e = e.saturating_add(1));
                            self.poll_gate.reset();
                            _ = self.active_login.try_set(None);
                            if terminal == SdkGatewayLoginState::Enrolled {
                                if let Some(conn_id) = snapshot.connection_id {
                                    self.finalize_enrolled(conn_id);
                                } else if let Some(dir) = self.caps {
                                    if let Some(gate) = self.on_enrolled_syncing {
                                        gate.mark_enrolled_syncing();
                                    }
                                    dir.bump_v2_catalog();
                                    dir.reload();
                                }
                            } else {
                                _ = self
                                    .login_notice
                                    .try_set(Some(CardLoginNotice::State(terminal)));
                                if let Some(dir) = self.caps {
                                    dir.reload();
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    self.poll_epoch.try_update(|e| *e = e.saturating_add(1));
                    self.poll_gate.reset();
                    _ = self.active_login.try_set(None);
                    _ = self.login_notice.try_set(Some(CardLoginNotice::Failed));
                }
            }
        });
    }

    #[inline(never)]
    fn start(self) {
        if self.login_busy.try_get_untracked().unwrap_or(true)
            || self
                .active_login
                .try_get_untracked()
                .is_none_or(|opt| opt.is_some())
        {
            return;
        }
        _ = self.login_busy.try_set(true);
        _ = self.login_notice.try_set(None);
        leptos::task::spawn_local(async move {
            let result = begin_sdk_gateway_login("").await;
            _ = self.login_busy.try_set(false);
            match result {
                Ok(login) => {
                    self.poll_gate.reset();
                    let Some(next_epoch) = self
                        .poll_epoch
                        .try_get_untracked()
                        .map(|epoch| epoch.saturating_add(1))
                    else {
                        return;
                    };
                    _ = self.poll_epoch.try_set(next_epoch);
                    let login_id = login.login_id.clone();
                    if login.state.is_terminal() {
                        _ = self.active_login.try_set(None);
                        if login.state == SdkGatewayLoginState::Enrolled
                            && let Some(conn_id) = login.connection_id
                        {
                            self.finalize_enrolled(conn_id);
                        } else {
                            _ = self
                                .login_notice
                                .try_set(Some(CardLoginNotice::State(login.state)));
                        }
                    } else {
                        _ = self.active_login.try_set(Some(login));
                        if self.poll_epoch.try_get_untracked() == Some(next_epoch) {
                            self.schedule_poll(LOGIN_POLL_FAST_MS, login_id, next_epoch);
                        }
                    }
                }
                Err(error) => {
                    if error == crate::api::ApiError::LocalConfirmationRequired {
                        trigger_sdk_gateway_prewarm();
                    }
                    crate::local_confirmation::prompt_if_required(self.local_confirmation, error);
                    _ = self
                        .login_notice
                        .try_set(Some(card_login_error_notice(error)));
                }
            }
        });
    }

    #[inline(never)]
    fn cancel(self) {
        let Some(current) = self.active_login.try_get_untracked().flatten() else {
            return;
        };
        if self.login_busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        let Some(cancel_epoch) = self
            .poll_epoch
            .try_get_untracked()
            .map(|epoch| epoch.saturating_add(1))
        else {
            return;
        };
        _ = self.login_busy.try_set(true);
        _ = self.poll_epoch.try_set(cancel_epoch);
        leptos::task::spawn_local(async move {
            let result = cancel_sdk_gateway_login(&current.login_id).await;
            if self.poll_epoch.try_get_untracked() != Some(cancel_epoch) {
                if let Ok(login) = &result
                    && login.state == SdkGatewayLoginState::Enrolled
                    && let Some(dir) = self.caps
                {
                    if let Some(gate) = self.on_enrolled_syncing {
                        gate.mark_enrolled_syncing();
                    }
                    dir.bump_v2_catalog();
                    dir.reload();
                }
                return;
            }
            _ = self.login_busy.try_set(false);
            if should_clear_card_login_on_cancel(&result) {
                _ = self.active_login.try_set(None);
            }
            match result {
                Ok(login) => {
                    if login.state == SdkGatewayLoginState::Enrolled
                        && let Some(conn_id) = login.connection_id
                    {
                        self.finalize_enrolled(conn_id);
                    } else {
                        _ = self
                            .login_notice
                            .try_set(Some(CardLoginNotice::State(login.state)));
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(self.local_confirmation, error);
                    _ = self
                        .login_notice
                        .try_set(Some(card_login_error_notice(error)));
                    if error != crate::api::ApiError::NotFound
                        && !current.state.is_terminal()
                        && self.poll_epoch.try_get_untracked() == Some(cancel_epoch)
                    {
                        self.poll_gate.reset();
                        self.schedule_poll(LOGIN_POLL_WAITING_MS, current.login_id, cancel_epoch);
                    }
                }
            }
        });
    }
}

#[inline(never)]
fn render_inline_notice(tone: NoticeTone, text: String) -> AnyView {
    view! {
        <Notice tone=tone presentation=NoticePresentation::Inline>{text}</Notice>
    }
    .into_any()
}

#[inline(never)]
fn render_badge(tone: BadgeTone, text: &'static str) -> AnyView {
    view! { <Badge tone=tone>{text}</Badge> }.into_any()
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn render_card_login_notice(locale: Locale, notice: CardLoginNotice) -> AnyView {
    let (tone, text) = match notice {
        CardLoginNotice::ConfirmRefresh => (
            NoticeTone::Status,
            td_string!(locale, models.gateway_login_enrolled_confirm_refresh),
        ),
        CardLoginNotice::LocalConfirmationNeeded => (
            NoticeTone::Status,
            td_string!(locale, local_confirmation.required_action_hint),
        ),
        CardLoginNotice::FreshAuthRequired => (
            NoticeTone::Error,
            td_string!(locale, models.gateway_write_forbidden),
        ),
        CardLoginNotice::State(SdkGatewayLoginState::Cancelled) => (
            NoticeTone::Status,
            td_string!(locale, models.gateway_login_cancelled),
        ),
        CardLoginNotice::State(SdkGatewayLoginState::Expired) => (
            NoticeTone::Caution,
            td_string!(locale, models.gateway_login_expired),
        ),
        CardLoginNotice::State(SdkGatewayLoginState::Denied) => (
            NoticeTone::Caution,
            td_string!(locale, models.gateway_login_denied),
        ),
        CardLoginNotice::State(SdkGatewayLoginState::Unknown) => (
            NoticeTone::Error,
            td_string!(locale, models.gateway_login_unknown),
        ),
        CardLoginNotice::State(_) | CardLoginNotice::Failed => (
            NoticeTone::Error,
            td_string!(locale, models.gateway_login_failed),
        ),
    };
    render_inline_notice(tone, text.to_owned())
}

/// Non-blocking workspace banner shown ONLY on Desktop when an operable connection exists while its
/// model catalog is still syncing or empty (`UI spec v5.3` §7.1a State 3).
#[component]
pub(crate) fn WorkspaceSyncBanner() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let Some(gate) = use_workspace_login_gate() else {
        return ().into_any();
    };
    if !is_tauri_host() {
        return ().into_any();
    }

    view! {
        {move || {
            let pathname = location.pathname.get();
            if is_login_gate_exempt_route(&pathname) {
                return ().into_any();
            }
            let WorkspaceLoginGateState::ConnectedCatalogSyncing { sdk_syncing } =
                gate.current_state(&pathname, caps)
            else {
                return ().into_any();
            };
            let msg = if sdk_syncing {
                t_string!(i18n, onboarding.gate_syncing_sdk)
            } else {
                t_string!(i18n, onboarding.gate_syncing_bridge)
            };
            let manage = t_string!(i18n, models.v2_setup_action);
            let refresh = t_string!(i18n, models.refresh);
            view! {
                <div id="workspace-sync-banner" class="ob-model-card-head" role="status">
                    <span class="inline-flex items-center gap-1 text-xs text-fg-secondary">
                        <span class="ob-status-dot" data-tone="caution" aria-hidden="true" />
                        <span>{msg}</span>
                    </span>
                    <div class="ob-compact-row-actions">
                        <a class="ob-onboarding-link" href="/settings/models">{manage}</a>
                        <button
                            type="button"
                            class="ob-button"
                            data-variant="chip"
                            data-size="sm"
                            on:click=move |_| gate.retry(caps)
                        >
                            {refresh}
                        </button>
                    </div>
                </div>
            }
            .into_any()
        }}
    }
    .into_any()
}

/// Solid-background 5-state Desktop `WorkspaceLoginGate` mounted in `AppLayout` strictly BEFORE
/// `OnboardingModal` and `LocalConfirmationDialog` (`UI spec v5.3` §7.1a).
#[component]
pub(crate) fn WorkspaceLoginGate() -> impl IntoView {
    let i18n = use_i18n();
    let location = use_location();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let Some(gate) = use_workspace_login_gate() else {
        return ().into_any();
    };
    if !is_tauri_host() {
        return ().into_any();
    }

    #[cfg(target_arch = "wasm32")]
    let session = SdkLoginSession::new(
        caps,
        use_context::<LocalConfirmationControl>(),
        Some(gate),
        None,
    );

    let gate_state = Memo::new(move |_| gate.current_state(&location.pathname.get(), caps));

    // Prewarm L2 TLS connection on entering LoginRequired when SDK Gateway sign-in is available.
    #[cfg(target_arch = "wasm32")]
    Effect::new(move |prev_login_required: Option<bool>| {
        let is_login_req = matches!(
            gate_state.get(),
            WorkspaceLoginGateState::LoginRequired {
                sdk_interactive: true,
                ..
            }
        );
        if is_login_req && prev_login_required != Some(true) {
            trigger_sdk_gateway_prewarm();
        }
        is_login_req
    });

    view! {
        {move || {
            let state = gate_state.get();
            let state_attr = match state {
                WorkspaceLoginGateState::UnknownLoading => {
                    if gate.anti_flash_elapsed.get() { "loading-slow" } else { "loading" }
                }
                WorkspaceLoginGateState::UnknownError => "error",
                WorkspaceLoginGateState::LoginRequired { .. } => "login-required",
                WorkspaceLoginGateState::Ready
                | WorkspaceLoginGateState::BridgeUnprovenCandidate
                | WorkspaceLoginGateState::ConnectedCatalogSyncing { .. } => return ().into_any(),
            };
            let title = t_string!(i18n, onboarding.gate_title);
            if matches!(state, WorkspaceLoginGateState::UnknownLoading) && !gate.anti_flash_elapsed.get() {
                return view! {
                    <div id="workspace-login-gate" class="ob-login-gate" data-state="loading" aria-busy="true">
                        <div class="ob-shell-topbar" on:mousedown=crate::api::desktop_chrome::start_drag />
                    </div>
                }
                .into_any();
            }

            let body = match state {
                WorkspaceLoginGateState::UnknownLoading => {
                    let msg = t_string!(i18n, onboarding.gate_loading_slow);
                    let retry = t_string!(i18n, common.retry);
                    let enter = t_string!(i18n, onboarding.gate_enter_local);
                    view! {
                        <p class="text-sm text-fg-muted m-0" role="status">{msg}</p>
                        <div class="ob-sign-actions">
                            <button id="workspace-gate-retry" type="button" class="ob-button" data-variant="chip" data-size="md" on:click=move |_| gate.retry(caps)>
                                {retry}
                            </button>
                            <button id="workspace-gate-enter-local" type="button" class="ob-button" data-variant="ghost" data-size="md" on:click=move |_| gate.skip()>
                                {enter}
                            </button>
                        </div>
                    }
                    .into_any()
                }
                WorkspaceLoginGateState::UnknownError => {
                    let msg = t_string!(i18n, onboarding.gate_check_failed).to_owned();
                    let retry = t_string!(i18n, common.retry);
                    let enter = t_string!(i18n, onboarding.gate_enter_local);
                    view! {
                        {render_inline_notice(NoticeTone::Caution, msg)}
                        <div class="ob-sign-actions">
                            <button id="workspace-gate-retry" type="button" class="ob-button" data-variant="primary" data-size="md" on:click=move |_| gate.retry(caps)>
                                {retry}
                            </button>
                            <button id="workspace-gate-enter-local" type="button" class="ob-button" data-variant="ghost" data-size="md" on:click=move |_| gate.skip()>
                                {enter}
                            </button>
                        </div>
                    }
                    .into_any()
                }
                WorkspaceLoginGateState::LoginRequired {
                    has_expired_sdk,
                    sdk_interactive,
                } => {
                    let subtitle = t_string!(i18n, onboarding.gate_subtitle);
                    let configure = t_string!(i18n, onboarding.gate_configure_other);
                    let enter = t_string!(i18n, onboarding.gate_enter_local);
                    #[cfg(target_arch = "wasm32")]
                    let sdk_controls = if sdk_interactive {
                        let busy = session.login_busy.get();
                        let in_flight = session.active_login.get().is_some();
                        let notice = session.login_notice.get();
                        let cta = if has_expired_sdk {
                            t_string!(i18n, onboarding.gate_primary_relogin)
                        } else {
                            t_string!(i18n, models.gateway_signin_acosmi)
                        };
                        let waiting = t_string!(i18n, models.gateway_login_waiting);
                        let cancel = t_string!(i18n, models.gateway_login_cancel);
                        let locale = i18n.get_locale();
                        view! {
                            <button
                                id="workspace-gate-acosmi-login"
                                type="button"
                                class="ob-button"
                                data-variant="primary"
                                data-size="md"
                                disabled=busy || in_flight
                                aria-busy=(busy && !in_flight).to_string()
                                on:click=move |_| session.start()
                            >
                                {cta}
                            </button>
                            {in_flight.then(|| view! {
                                <p class="text-xs text-fg-muted m-0" role="status">{waiting}</p>
                                <button
                                    type="button"
                                    class="ob-button"
                                    data-variant="danger-text"
                                    data-size="sm"
                                    disabled=busy
                                    on:click=move |_| session.cancel()
                                >
                                    {cancel}
                                </button>
                            })}
                            {notice.map(|n| render_card_login_notice(locale, n))}
                        }
                        .into_any()
                    } else {
                        ().into_any()
                    };
                    #[cfg(not(target_arch = "wasm32"))]
                    let sdk_controls = {
                        let _ = (has_expired_sdk, sdk_interactive);
                        ().into_any()
                    };
                    view! {
                        <h2 class="text-base font-semibold text-fg m-0">{title}</h2>
                        <p class="text-sm text-fg-muted m-0">{subtitle}</p>
                        <div class="ob-sign-actions">
                            {sdk_controls}
                            <a id="workspace-gate-configure-models" class="ob-onboarding-link" href="/settings/models">
                                {configure}
                            </a>
                            <button id="workspace-gate-enter-local" type="button" class="ob-button" data-variant="ghost" data-size="md" on:click=move |_| gate.skip()>
                                {enter}
                            </button>
                        </div>
                    }
                    .into_any()
                }
                _ => return ().into_any(),
            };

            view! {
                <div
                    id="workspace-login-gate"
                    class="ob-login-gate"
                    data-state=state_attr
                    aria-busy=matches!(state, WorkspaceLoginGateState::UnknownLoading).to_string()
                    role="region"
                    aria-label=title
                >
                    <div class="ob-shell-topbar" on:mousedown=crate::api::desktop_chrome::start_drag />
                    <div class="ob-auth-state">
                        <div class="ob-sign-card">
                            <div class="ob-sign-header">
                                <BrandMark sign_in=true />
                                <div class="ob-sign-wordmark-heading">
                                    <BrandWordmark sign_in=true />
                                </div>
                            </div>
                            {body}
                        </div>
                    </div>
                </div>
            }
            .into_any()
        }}
    }
    .into_any()
}

/// Closed step set of the manual 3-step setup guide modal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OnboardingStep {
    /// Step 1: 1-click Acosmi SDK Gateway sign-in (skippable).
    Account,
    /// Step 2: Live model readiness across all 3 sources + Custom API / Account Bridge entry.
    Models,
    /// Step 3 (Desktop-only): On-demand macOS Accessibility permission + honest browser status.
    Computer,
}

impl OnboardingStep {
    const fn tab_id(self) -> &'static str {
        match self {
            Self::Account => "onboarding-tab-account",
            Self::Models => "onboarding-tab-models",
            Self::Computer => "onboarding-tab-computer",
        }
    }
}

const DESKTOP_STEPS: &[OnboardingStep] = &[
    OnboardingStep::Account,
    OnboardingStep::Models,
    OnboardingStep::Computer,
];
const WEB_STEPS: &[OnboardingStep] = &[OnboardingStep::Account, OnboardingStep::Models];

/// Steps presented for the active host mode (Web/Server automatically skips Desktop-only Step 3).
#[must_use]
pub(crate) const fn onboarding_steps_for_host(is_tauri: bool) -> &'static [OnboardingStep] {
    if is_tauri { DESKTOP_STEPS } else { WEB_STEPS }
}

/// Closed Step 1 presentation state for an optional primary SDK gateway connection.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step1ConnectionState {
    /// No persisted connection yet; show 1-click Acosmi sign-in CTA.
    Disconnected,
    /// Connection exists but is expired, disabled, or requires re-authentication.
    ReauthRequired,
    /// Connection is `Ready`, enabled, and does not need login.
    Connected,
}

/// Classify Step 1's Acosmi connection honesty state without ever marking expired/disabled rows ready.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn step1_connection_state(
    conn: Option<&SdkGatewayConnectionSummary>,
) -> Step1ConnectionState {
    match conn {
        None => Step1ConnectionState::Disconnected,
        Some(row) if gateway_connection_operable(row) => Step1ConnectionState::Connected,
        Some(_) => Step1ConnectionState::ReauthRequired,
    }
}

/// Mount-scoped handle for opening/dismissing the manual setup guide from Zone 1 `(i)` or `/settings`.
#[derive(Clone, Copy)]
pub(crate) struct OnboardingControl {
    pub(crate) open: RwSignal<bool>,
    pub(crate) step: RwSignal<OnboardingStep>,
}

impl OnboardingControl {
    pub(crate) fn provide() {
        provide_context(Self {
            open: RwSignal::new(false),
            step: RwSignal::new(OnboardingStep::Account),
        });
    }

    /// Explicitly open the guide at Step 1 (Zone 1 `(i)` button or `/settings` re-entry).
    pub(crate) fn open_guide(self) {
        self.step.try_set(OnboardingStep::Account);
        self.open.try_set(true);
    }

    /// Close the manual guide modal.
    pub(crate) fn dismiss(self) {
        self.open.try_set(false);
    }
}

pub(crate) fn use_onboarding() -> OnboardingControl {
    expect_context::<OnboardingControl>()
}

/// Manual-entry setup guide modal mounted inside `AppLayout` (never auto-opens on cold start to
/// prevent dual-overlay focus fighting with `WorkspaceLoginGate`; mounted strictly BEFORE
/// `LocalConfirmationDialog` so OS confirmation always paints above it).
#[component]
pub(crate) fn OnboardingModal() -> impl IntoView {
    let i18n = use_i18n();
    let control = use_onboarding();

    view! {
        <Dialog
            id="onboarding-dialog"
            open=control.open
            on_close=UnsyncCallback::new(move |()| control.dismiss())
        >
            <DialogContent
                title=move || t_string!(i18n, onboarding.title).to_owned()
                description=move || t_string!(i18n, onboarding.description).to_owned()
            >
                {move || control.open.get().then(|| view! { <OnboardingBody control /> })}
            </DialogContent>
        </Dialog>
    }
}

#[component]
fn OnboardingBody(control: OnboardingControl) -> impl IntoView {
    let i18n = use_i18n();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    #[cfg(target_arch = "wasm32")]
    let local_confirmation = use_context::<LocalConfirmationControl>();
    let desktop = is_tauri_host();

    let steps = onboarding_steps_for_host(desktop);

    // Step 1 SDK gateway state (on-demand only while modal is open).
    #[cfg(target_arch = "wasm32")]
    let gateway_connections = RwSignal::new(Vec::<SdkGatewayConnectionSummary>::new());
    #[cfg(target_arch = "wasm32")]
    let session = SdkLoginSession::new(
        caps,
        local_confirmation,
        use_workspace_login_gate(),
        Some(gateway_connections),
    );

    // Step 3 Desktop on-demand Accessibility request state (NEVER triggered automatically).
    let permission_busy = RwSignal::new(false);
    let permission_feedback = RwSignal::new(None::<(NoticeTone, String)>);

    let sdk_policy = Signal::derive(move || {
        caps.map_or(SourceSurfacePolicy::Loading, |dir| {
            source_surface_policy(
                dir.status.get(),
                dir.entry(RuntimeCapabilityId::ModelSdkGateway),
            )
        })
    });

    #[cfg(target_arch = "wasm32")]
    {
        let read_epoch = RwSignal::new(0_u64);
        Effect::new(move |_| {
            let interactive = matches!(sdk_policy.get(), SourceSurfacePolicy::Interactive { .. });
            let _catalog_epoch = caps.map(|dir| dir.v2_catalog_epoch.get());
            if !interactive {
                _ = gateway_connections.try_set(Vec::new());
                return;
            }
            let Some(epoch) = read_epoch
                .try_get_untracked()
                .map(|val| val.saturating_add(1))
            else {
                return;
            };
            _ = read_epoch.try_set(epoch);
            leptos::task::spawn_local(async move {
                if let Ok(list) = list_sdk_gateway_connections().await
                    && read_epoch.try_get_untracked() == Some(epoch)
                {
                    if desktop
                        && primary_gateway_connection(&list.connections)
                            .is_none_or(|row| !gateway_connection_operable(row))
                    {
                        trigger_sdk_gateway_prewarm();
                    }
                    _ = gateway_connections.try_set(list.connections);
                }
            });
        });
    }

    let request_accessibility = move |_| {
        if permission_busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        _ = permission_busy.try_set(true);
        _ = permission_feedback.try_set(None);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local(async move {
            let result = crate::api::native_control::request_accessibility_permission().await;
            _ = permission_busy.try_set(false);
            match result {
                Ok(resp) => {
                    if resp.permissions.accessibility == NativeAccessibilityPermissionState::Granted
                    {
                        _ = permission_feedback.try_set(None);
                    } else {
                        _ = permission_feedback.try_set(Some((
                            NoticeTone::Status,
                            t_string!(i18n, onboarding.step3_permission_requested).to_owned(),
                        )));
                    }
                    if let Some(dir) = caps {
                        dir.reload();
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    let (tone, text) = if error == crate::api::ApiError::LocalConfirmationRequired {
                        (
                            NoticeTone::Status,
                            t_string!(i18n, local_confirmation.required_action_hint).to_owned(),
                        )
                    } else {
                        (
                            NoticeTone::Error,
                            t_string!(i18n, onboarding.step3_permission_failed).to_owned(),
                        )
                    };
                    _ = permission_feedback.try_set(Some((tone, text)));
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            _ = permission_busy.try_set(false);
            _ = permission_feedback.try_set(Some((
                NoticeTone::Error,
                t_string!(i18n, onboarding.step3_permission_failed).to_owned(),
            )));
        }
    };

    let step_idx = move || {
        let current = control.step.get();
        steps.iter().position(|step| *step == current).unwrap_or(0)
    };
    let step_idx_untracked = move || {
        let current = control.step.get_untracked();
        steps.iter().position(|step| *step == current).unwrap_or(0)
    };

    let go_prev = move |_| {
        let idx = step_idx_untracked();
        if idx > 0 {
            control.step.set(steps[idx - 1]);
        }
    };
    let go_next = move |_| {
        let idx = step_idx_untracked();
        if idx + 1 < steps.len() {
            control.step.set(steps[idx + 1]);
        }
    };

    let on_tablist_keydown = move |event: leptos::ev::KeyboardEvent| {
        let idx = step_idx_untracked();
        let next = match event.key().as_str() {
            "ArrowRight" => Some((idx + 1) % steps.len()),
            "ArrowLeft" => Some((idx + steps.len() - 1) % steps.len()),
            "Home" => Some(0),
            "End" => Some(steps.len() - 1),
            _ => None,
        };
        if let Some(target_idx) = next {
            event.prevent_default();
            let target_step = steps[target_idx];
            control.step.set(target_step);
            #[cfg(target_arch = "wasm32")]
            {
                use wasm_bindgen::JsCast as _;
                if let Some(el) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.get_element_by_id(target_step.tab_id()))
                    .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
                {
                    let _ = el.focus();
                }
            }
        }
    };

    let native_policy = Signal::derive(move || {
        caps.map_or(NativeSurfacePolicy::Loading, |dir| {
            native_surface_policy(
                desktop,
                dir.status.get(),
                dir.entry(RuntimeCapabilityId::NativeControl),
            )
        })
    });

    let source_badge = |locale: Locale,
                        status: RuntimeCapabilitiesStatus,
                        entry: Option<RuntimeCapabilityEntry>|
     -> (BadgeTone, &'static str) {
        let Some(entry) = entry else {
            return match status {
                RuntimeCapabilitiesStatus::Failed | RuntimeCapabilitiesStatus::Ready => (
                    BadgeTone::Caution,
                    td_string!(locale, onboarding.status_attention),
                ),
                RuntimeCapabilitiesStatus::Idle | RuntimeCapabilitiesStatus::Loading => {
                    (BadgeTone::Neutral, td_string!(locale, common.loading))
                }
            };
        };
        match (entry.state(), entry.reason_code()) {
            (RuntimeCapabilityState::Ready, _) => (
                BadgeTone::Success,
                td_string!(locale, onboarding.status_ready),
            ),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
            ) => (
                BadgeTone::Caution,
                td_string!(locale, models.bridge_unproven_candidate_badge),
            ),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing,
            ) => (
                BadgeTone::Neutral,
                td_string!(locale, onboarding.status_unconfigured),
            ),
            (RuntimeCapabilityState::Unsupported, _) => (
                BadgeTone::Neutral,
                td_string!(locale, onboarding.status_unsupported),
            ),
            _ => (
                BadgeTone::Caution,
                td_string!(locale, onboarding.status_attention),
            ),
        }
    };

    view! {
        <DialogBody>
            <div
                class="ob-onboarding-steps"
                role="tablist"
                aria-label=move || t_string!(i18n, onboarding.steps_label).to_owned()
                on:keydown=on_tablist_keydown
            >
                {steps
                    .iter()
                    .enumerate()
                    .map(|(index, &step_item)| {
                        let label = move || match step_item {
                            OnboardingStep::Account => t_string!(i18n, onboarding.step1_tab),
                            OnboardingStep::Models => t_string!(i18n, onboarding.step2_tab),
                            OnboardingStep::Computer => t_string!(i18n, onboarding.step3_tab),
                        };
                        view! {
                            <button
                                id=step_item.tab_id()
                                type="button"
                                role="tab"
                                class="ob-onboarding-step"
                                aria-controls="onboarding-step-panel"
                                aria-selected=move || (control.step.get() == step_item).to_string()
                                tabindex=move || if control.step.get() == step_item { "0" } else { "-1" }
                                on:click=move |_| control.step.set(step_item)
                            >
                                <span>{format!("{}. ", index + 1)}</span>
                                <span>{label}</span>
                            </button>
                        }
                    })
                    .collect_view()}
            </div>

            {move || {
                let locale = i18n.get_locale();
                match control.step.get() {
                    OnboardingStep::Account => {
                        let body = match sdk_policy.get() {
                            SourceSurfacePolicy::Loading => view! {
                                <p class="ob-loading" role="status">{td_string!(locale, common.loading)}</p>
                            }
                            .into_any(),
                            SourceSurfacePolicy::LoadFailed => render_inline_notice(
                                NoticeTone::Error,
                                td_string!(locale, models.capability_load_failed).to_owned(),
                            ),
                            SourceSurfacePolicy::ReadOnlyBlocked(reason) => render_inline_notice(
                                NoticeTone::Status,
                                capability_reason_text(locale, reason).to_owned(),
                            ),
                            SourceSurfacePolicy::Interactive { .. } => {
                                #[cfg(target_arch = "wasm32")]
                                {
                                    let primary = gateway_connections
                                        .with(|rows| primary_gateway_connection(rows).cloned());
                                    let state = step1_connection_state(primary.as_ref());
                                    let busy = session.login_busy.get();
                                    let in_flight = session.active_login.get().is_some();
                                    let notice = session.login_notice.get();
                                    let conn_row = primary.map(|conn| {
                                        let (primary_name, secondary) = split_profile_summary(&conn.name);
                                        let primary_name = primary_name.to_owned();
                                        let secondary = secondary.map(str::to_owned);
                                        let is_connected = state == Step1ConnectionState::Connected;
                                        let (tone, badge_text) = if is_connected {
                                            (BadgeTone::Success, td_string!(locale, shell.account_connected))
                                        } else {
                                            (BadgeTone::Caution, td_string!(locale, shell.account_relogin_needed))
                                        };
                                        view! {
                                            <div class="ob-onboarding-row">
                                                <div class="ob-compact-row-main">
                                                    <strong class="text-sm font-semibold text-fg">{primary_name}</strong>
                                                    {secondary.map(|sub| view! {
                                                        <span class="text-xs text-fg-muted">{sub}</span>
                                                    })}
                                                </div>
                                                {render_badge(tone, badge_text)}
                                            </div>
                                        }
                                    });
                                    let show_signin_cta = state != Step1ConnectionState::Connected;
                                    view! {
                                        {conn_row}
                                        {show_signin_cta.then(|| view! {
                                            <div class="ob-onboarding-actions">
                                                <button
                                                    id="onboarding-acosmi-login"
                                                    type="button"
                                                    class="ob-button"
                                                    data-variant="primary"
                                                    data-size="md"
                                                    disabled=busy || in_flight
                                                    aria-busy=(busy && !in_flight).to_string()
                                                    on:click=move |_| session.start()
                                                >
                                                    <IconView icon=Icon::LogIn size=IconSize::Inline />
                                                    <span>{td_string!(locale, models.gateway_signin_acosmi)}</span>
                                                </button>
                                                {in_flight.then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="ob-button"
                                                        data-variant="danger-text"
                                                        data-size="sm"
                                                        disabled=busy
                                                        on:click=move |_| session.cancel()
                                                    >
                                                        {td_string!(locale, models.gateway_login_cancel)}
                                                    </button>
                                                })}
                                            </div>
                                            {in_flight.then(|| view! {
                                                <p class="text-xs text-fg-muted m-0" role="status">
                                                    {td_string!(locale, models.gateway_login_waiting)}
                                                </p>
                                            })}
                                        })}
                                        {notice.map(|n| render_card_login_notice(locale, n))}
                                    }
                                    .into_any()
                                }
                                #[cfg(not(target_arch = "wasm32"))]
                                {
                                    view! {
                                        <a class="ob-onboarding-link" href="/settings/models">
                                            {td_string!(locale, models.gateway_signin_acosmi)}
                                        </a>
                                    }
                                    .into_any()
                                }
                            }
                        };
                        view! {
                            <div
                                id="onboarding-step-panel"
                                class="ob-onboarding-panel"
                                role="tabpanel"
                                aria-labelledby=OnboardingStep::Account.tab_id()
                            >
                                <h3 class="text-base font-semibold text-fg m-0">{td_string!(locale, onboarding.step1_title)}</h3>
                                <p class="text-sm text-fg-muted m-0">{td_string!(locale, onboarding.step1_body)}</p>
                                {body}
                            </div>
                        }
                        .into_any()
                    }

                    OnboardingStep::Models => {
                        let status = caps.map_or(RuntimeCapabilitiesStatus::Loading, |dir| dir.status.get());
                        let readiness = match caps.map_or(HomeModelReadiness::Hidden, RuntimeCapabilitiesDirectory::home_readiness) {
                            HomeModelReadiness::Ready => render_inline_notice(
                                NoticeTone::Success,
                                td_string!(locale, onboarding.step2_ready_note).to_owned(),
                            ),
                            HomeModelReadiness::Unconfigured => render_inline_notice(
                                NoticeTone::Status,
                                td_string!(locale, onboarding.step2_unconfigured_note).to_owned(),
                            ),
                            HomeModelReadiness::Hidden => ().into_any(),
                        };
                        let rows = [
                            (RuntimeCapabilityId::ModelSdkGateway, td_string!(locale, models.sdk_gateway_source)),
                            (RuntimeCapabilityId::ModelCustomV1, td_string!(locale, models.custom_source)),
                            (RuntimeCapabilityId::ModelAccountBridge, td_string!(locale, models.account_bridge_source)),
                        ];
                        view! {
                            <div
                                id="onboarding-step-panel"
                                class="ob-onboarding-panel"
                                role="tabpanel"
                                aria-labelledby=OnboardingStep::Models.tab_id()
                            >
                                <h3 class="text-base font-semibold text-fg m-0">{td_string!(locale, onboarding.step2_title)}</h3>
                                <p class="text-sm text-fg-muted m-0">{td_string!(locale, onboarding.step2_body)}</p>
                                {readiness}
                                {rows
                                    .into_iter()
                                    .map(|(cap_id, label)| {
                                        let (tone, text) = source_badge(
                                            locale,
                                            status,
                                            caps.and_then(|dir| dir.entry(cap_id)),
                                        );
                                        view! {
                                            <div class="ob-onboarding-row">
                                                <span class="text-sm font-medium text-fg">{label}</span>
                                                {render_badge(tone, text)}
                                            </div>
                                        }
                                    })
                                    .collect_view()}
                                <div class="ob-onboarding-actions">
                                    <a
                                        class="ob-onboarding-link"
                                        href="/settings/models"
                                        on:click=move |_| control.dismiss()
                                    >
                                        <IconView icon=Icon::Box size=IconSize::Inline />
                                        <span>{td_string!(locale, onboarding.step2_open_models)}</span>
                                    </a>
                                    <button
                                        type="button"
                                        class="ob-button"
                                        data-variant="chip"
                                        data-size="sm"
                                        on:click=move |_| {
                                            if let Some(dir) = caps {
                                                dir.reload();
                                            }
                                        }
                                    >
                                        <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                        <span>{td_string!(locale, onboarding.recheck)}</span>
                                    </button>
                                </div>
                            </div>
                        }
                        .into_any()
                    }

                    OnboardingStep::Computer => {
                        let policy = native_policy.get();
                        let busy = permission_busy.get();
                        let feedback = (policy != NativeSurfacePolicy::Interactive)
                            .then(|| permission_feedback.get())
                            .flatten();
                        let native_section = match policy {
                            NativeSurfacePolicy::Hidden => ().into_any(),
                            NativeSurfacePolicy::Loading => view! {
                                <p class="ob-loading" role="status">{td_string!(locale, common.loading)}</p>
                            }
                            .into_any(),
                            NativeSurfacePolicy::LoadFailed => render_inline_notice(
                                NoticeTone::Error,
                                td_string!(locale, models.capability_load_failed).to_owned(),
                            ),
                            NativeSurfacePolicy::Interactive => view! {
                                <div class="ob-onboarding-row">
                                    <span class="text-sm font-medium text-fg">{td_string!(locale, onboarding.step3_accessibility_label)}</span>
                                    {render_badge(BadgeTone::Success, td_string!(locale, onboarding.status_ready))}
                                </div>
                            }
                            .into_any(),
                            NativeSurfacePolicy::RequestAccessibilityPermission => view! {
                                <div class="ob-onboarding-row">
                                    <span class="text-sm font-medium text-fg">{td_string!(locale, onboarding.step3_accessibility_label)}</span>
                                    {render_badge(BadgeTone::Caution, td_string!(locale, onboarding.step3_permission_needed))}
                                </div>
                                <div class="ob-onboarding-actions">
                                    <button
                                        id="onboarding-request-accessibility"
                                        type="button"
                                        class="ob-button"
                                        data-variant="primary"
                                        data-size="md"
                                        disabled=busy
                                        aria-busy=busy.to_string()
                                        on:click=move |_| request_accessibility(())
                                    >
                                        <IconView icon=Icon::ShieldCheck size=IconSize::Inline />
                                        <span>{td_string!(locale, onboarding.step3_open_accessibility)}</span>
                                    </button>
                                    <button
                                        type="button"
                                        class="ob-button"
                                        data-variant="chip"
                                        data-size="sm"
                                        disabled=busy
                                        on:click=move |_| {
                                            _ = permission_feedback.try_set(None);
                                            if let Some(dir) = caps {
                                                dir.reload();
                                            }
                                        }
                                    >
                                        <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                        <span>{td_string!(locale, onboarding.recheck)}</span>
                                    </button>
                                </div>
                            }
                            .into_any(),
                            NativeSurfacePolicy::SourceUnprovenReadOnly => render_inline_notice(
                                NoticeTone::Caution,
                                td_string!(locale, onboarding.step3_source_unproven).to_owned(),
                            ),
                            NativeSurfacePolicy::ReadOnlyBlocked(reason) => render_inline_notice(
                                NoticeTone::Status,
                                native_capability_reason_text(locale, reason).to_owned(),
                            ),
                        };
                        let browser_ready = caps
                            .and_then(|dir| dir.entry(RuntimeCapabilityId::BrowserControl))
                            .is_some_and(|e| e.state() == RuntimeCapabilityState::Ready);
                        let (browser_tone, browser_label) = if browser_ready {
                            (BadgeTone::Success, td_string!(locale, onboarding.status_ready))
                        } else {
                            (BadgeTone::Neutral, td_string!(locale, onboarding.step3_browser_not_enabled))
                        };
                        view! {
                            <div
                                id="onboarding-step-panel"
                                class="ob-onboarding-panel"
                                role="tabpanel"
                                aria-labelledby=OnboardingStep::Computer.tab_id()
                            >
                                <h3 class="text-base font-semibold text-fg m-0">{td_string!(locale, onboarding.step3_title)}</h3>
                                <p class="text-sm text-fg-muted m-0">{td_string!(locale, onboarding.step3_body)}</p>
                                {native_section}
                                {feedback.map(|(tone, text)| render_inline_notice(tone, text))}
                                <div class="ob-onboarding-row">
                                    <span class="text-sm font-medium text-fg">{td_string!(locale, onboarding.step3_browser_label)}</span>
                                    {render_badge(browser_tone, browser_label)}
                                </div>
                            </div>
                        }
                        .into_any()
                    }
                }
            }}
        </DialogBody>
        <DialogFooter>
            <button
                id="onboarding-skip"
                type="button"
                class="ob-button"
                data-variant="ghost"
                data-size="md"
                on:click=move |_| control.dismiss()
            >
                {move || t!(i18n, onboarding.skip)}
            </button>
            <div class="ob-onboarding-footer-end">
                {move || (step_idx() > 0).then(|| view! {
                    <button
                        type="button"
                        class="ob-button"
                        data-variant="chip"
                        data-size="md"
                        on:click=move |_| go_prev(())
                    >
                        {t_string!(i18n, onboarding.back)}
                    </button>
                })}
                {move || if step_idx() + 1 < steps.len() {
                    view! {
                        <button
                            id="onboarding-next"
                            type="button"
                            class="ob-button"
                            data-variant="primary"
                            data-size="md"
                            on:click=move |_| go_next(())
                        >
                            {t_string!(i18n, onboarding.next)}
                        </button>
                    }
                    .into_any()
                } else {
                    view! {
                        <button
                            id="onboarding-finish"
                            type="button"
                            class="ob-button"
                            data-variant="primary"
                            data-size="md"
                            on:click=move |_| control.dismiss()
                        >
                            {t_string!(i18n, onboarding.finish)}
                        </button>
                    }
                    .into_any()
                }}
            </div>
        </DialogFooter>
    }
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::account_bridge::AccountBridgeConnector;
    use openmybot_contracts::model_connections::ModelConnectionSource;
    use openmybot_contracts::sdk_gateway_login::SdkGatewayConnectionState;
    use time::OffsetDateTime;

    use super::*;

    fn cap(id: RuntimeCapabilityId, reason: RuntimeCapabilityReasonCode) -> RuntimeCapabilityEntry {
        RuntimeCapabilityEntry::try_new(id, reason.state(), reason).expect("closed capability")
    }

    fn base_desktop_inputs() -> WorkspaceGateInputs {
        WorkspaceGateInputs {
            is_desktop: true,
            route_exempt: false,
            skipped: false,
            unlocked_once: false,
            enrolled_syncing_hint: false,
            caps_status: RuntimeCapabilitiesStatus::Ready,
            selection_v2: None,
            custom: Some(cap(
                RuntimeCapabilityId::ModelCustomV1,
                RuntimeCapabilityReasonCode::ModelKeyMissing,
            )),
            sdk_gateway: Some(cap(
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ModelKeyMissing,
            )),
            account_bridge: Some(cap(
                RuntimeCapabilityId::ModelAccountBridge,
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
            )),
            sdk_probe: SdkGateProbe::NotNeeded,
            bridge_probe: BridgeGateProbe::NoneOperable,
        }
    }

    fn bridge_conn(
        id: &str,
        state: AccountBridgeConnectionState,
        enabled: bool,
    ) -> AccountBridgeConnection {
        AccountBridgeConnection {
            id: id.to_owned(),
            source: ModelConnectionSource::AccountBridge,
            name: "Personal".to_owned(),
            connector: AccountBridgeConnector::Openai,
            account_id: "acct_1".to_owned(),
            enabled,
            revision: 1,
            credential_generation: 1,
            state,
            needs_login: state != AccountBridgeConnectionState::Ready,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    fn bridge_model(conn_id: &str, enabled: bool, retired: bool) -> AccountBridgeModelCatalogEntry {
        AccountBridgeModelCatalogEntry {
            source: ModelConnectionSource::AccountBridge,
            connection_id: conn_id.to_owned(),
            connection_revision: 1,
            catalog_revision: 1,
            connector: AccountBridgeConnector::Openai,
            model_id: format!("account_bridge:{conn_id}:gpt-5"),
            model: "gpt-5".to_owned(),
            name: "GPT-5".to_owned(),
            enabled,
            retired,
            image_input: Some(true),
            supported_thinking_efforts: None,
            default_thinking_effort: None,
            vendor_brand: None,
        }
    }

    #[test]
    fn host_steps_skip_desktop_computer_step_on_web_and_server() {
        assert_eq!(
            onboarding_steps_for_host(true),
            &[
                OnboardingStep::Account,
                OnboardingStep::Models,
                OnboardingStep::Computer
            ]
        );
        assert_eq!(
            onboarding_steps_for_host(false),
            &[OnboardingStep::Account, OnboardingStep::Models]
        );
    }

    #[test]
    fn step1_connection_state_never_claims_connected_for_inoperable_connections() {
        let ready = SdkGatewayConnectionSummary {
            connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
            revision: 1,
            name: "Alice · alice@example.com".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: true,
            needs_login: false,
        };
        let auth_required = SdkGatewayConnectionSummary {
            state: SdkGatewayConnectionState::AuthRequired,
            needs_login: true,
            ..ready.clone()
        };
        let disabled = SdkGatewayConnectionSummary {
            enabled: false,
            ..ready.clone()
        };

        assert_eq!(
            step1_connection_state(None),
            Step1ConnectionState::Disconnected
        );
        assert_eq!(
            step1_connection_state(Some(&ready)),
            Step1ConnectionState::Connected
        );
        assert_eq!(
            step1_connection_state(Some(&auth_required)),
            Step1ConnectionState::ReauthRequired
        );
        assert_eq!(
            step1_connection_state(Some(&disabled)),
            Step1ConnectionState::ReauthRequired
        );
    }

    #[test]
    fn workspace_login_gate_enforces_all_five_states_and_never_misclassifies_errors_or_empty_bridge()
     {
        assert_eq!(WORKSPACE_GATE_ANTI_FLASH_MS, 400);

        // Web/Server host NEVER activates Desktop WorkspaceLoginGate.
        let mut server = base_desktop_inputs();
        server.is_desktop = false;
        assert_eq!(
            classify_workspace_login_gate(&server),
            WorkspaceLoginGateState::Ready
        );

        // State 1a: Loading capabilities or pending required probe -> UnknownLoading.
        let mut loading_caps = base_desktop_inputs();
        loading_caps.caps_status = RuntimeCapabilitiesStatus::Loading;
        assert_eq!(
            classify_workspace_login_gate(&loading_caps),
            WorkspaceLoginGateState::UnknownLoading
        );
        let mut loading_bridge_probe = base_desktop_inputs();
        loading_bridge_probe.bridge_probe = BridgeGateProbe::Loading;
        assert_eq!(
            classify_workspace_login_gate(&loading_bridge_probe),
            WorkspaceLoginGateState::UnknownLoading
        );
        let mut loading_sdk_probe = base_desktop_inputs();
        loading_sdk_probe.sdk_gateway = Some(cap(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderUnproven,
        ));
        loading_sdk_probe.sdk_probe = SdkGateProbe::Loading;
        assert_eq!(
            classify_workspace_login_gate(&loading_sdk_probe),
            WorkspaceLoginGateState::UnknownLoading
        );
        assert!(needs_sdk_probe(loading_sdk_probe.sdk_gateway));
        assert!(!needs_sdk_probe(base_desktop_inputs().sdk_gateway));
        assert!(needs_bridge_probe(base_desktop_inputs().account_bridge));
        assert!(!needs_bridge_probe(Some(cap(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked,
        ))));

        // State 1b: Failed capability read or failed/truncated probe -> UnknownError (NEVER LoginRequired!).
        let mut failed_caps = base_desktop_inputs();
        failed_caps.caps_status = RuntimeCapabilitiesStatus::Failed;
        assert_eq!(
            classify_workspace_login_gate(&failed_caps),
            WorkspaceLoginGateState::UnknownError
        );
        let mut failed_bridge = base_desktop_inputs();
        failed_bridge.bridge_probe = BridgeGateProbe::Failed;
        assert_eq!(
            classify_workspace_login_gate(&failed_bridge),
            WorkspaceLoginGateState::UnknownError
        );
        let truncated_sdk = SdkGatewayConnectionList {
            connections: vec![],
            truncated: true,
        };
        assert_eq!(
            sdk_connection_probe_from_list(&truncated_sdk),
            SdkGateProbe::IncompleteOrFailed
        );
        let mut truncated_inputs = base_desktop_inputs();
        truncated_inputs.sdk_gateway = Some(cap(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderExpired,
        ));
        truncated_inputs.sdk_probe = SdkGateProbe::IncompleteOrFailed;
        assert_eq!(
            classify_workspace_login_gate(&truncated_inputs),
            WorkspaceLoginGateState::UnknownError
        );

        // State 2: Confirmed zero operable sources (even with AccountBridgeSourceUnproven) -> LoginRequired.
        let zero_sources = base_desktop_inputs();
        assert_eq!(
            classify_workspace_login_gate(&zero_sources),
            WorkspaceLoginGateState::LoginRequired {
                has_expired_sdk: false,
                sdk_interactive: true,
            }
        );
        // Expired SDK connection adapts CTA label to re-login.
        let mut expired_sdk = base_desktop_inputs();
        expired_sdk.sdk_gateway = Some(cap(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderExpired,
        ));
        expired_sdk.sdk_probe = SdkGateProbe::NoneOperable {
            has_inoperable: true,
        };
        assert_eq!(
            classify_workspace_login_gate(&expired_sdk),
            WorkspaceLoginGateState::LoginRequired {
                has_expired_sdk: true,
                sdk_interactive: true,
            }
        );

        // State 3: Operable SDK or Bridge connection with empty catalog unlocks login gate -> ConnectedCatalogSyncing.
        let mut sdk_syncing = base_desktop_inputs();
        sdk_syncing.sdk_gateway = Some(cap(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderUnproven,
        ));
        sdk_syncing.sdk_probe = SdkGateProbe::HasOperable;
        assert_eq!(
            classify_workspace_login_gate(&sdk_syncing),
            WorkspaceLoginGateState::ConnectedCatalogSyncing { sdk_syncing: true }
        );
        assert!(has_any_operable_or_ready_source(&sdk_syncing));

        let mut bridge_syncing = base_desktop_inputs();
        bridge_syncing.bridge_probe = BridgeGateProbe::OperableEmptyCatalog;
        assert_eq!(
            classify_workspace_login_gate(&bridge_syncing),
            WorkspaceLoginGateState::ConnectedCatalogSyncing { sdk_syncing: false }
        );
        assert!(has_any_operable_or_ready_source(&bridge_syncing));

        // State 4: AccountBridgeSourceUnproven unlocks candidate state ONLY with operable conn + >=1 enabled && !retired model.
        let conn_a = "11234567-89ab-4def-8123-456789abcdef";
        let conns = vec![bridge_conn(
            conn_a,
            AccountBridgeConnectionState::Ready,
            true,
        )];
        assert!(!bridge_catalog_has_active_model(&conns, &[]));
        assert!(!bridge_catalog_has_active_model(
            &conns,
            &[bridge_model(conn_a, true, true)] // retired
        ));
        assert!(!bridge_catalog_has_active_model(
            &conns,
            &[bridge_model(conn_a, false, false)] // disabled
        ));
        assert!(bridge_catalog_has_active_model(
            &conns,
            &[bridge_model(conn_a, true, false)] // enabled && !retired
        ));
        let mut bridge_candidate = base_desktop_inputs();
        bridge_candidate.bridge_probe = BridgeGateProbe::OperableWithModels;
        assert_eq!(
            classify_workspace_login_gate(&bridge_candidate),
            WorkspaceLoginGateState::BridgeUnprovenCandidate
        );

        // State 5: Custom API Ready OR ModelSelectionV2 Ready unlocks even when SDK >24h stale or
        // Account Bridge has mixed expired + ready connections.
        let mut custom_ready = base_desktop_inputs();
        custom_ready.custom = Some(cap(
            RuntimeCapabilityId::ModelCustomV1,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        ));
        assert_eq!(
            classify_workspace_login_gate(&custom_ready),
            WorkspaceLoginGateState::Ready
        );
        assert!(has_any_operable_or_ready_source(&custom_ready));

        let mut stale_sdk_active_v2 = base_desktop_inputs();
        stale_sdk_active_v2.selection_v2 = Some(cap(
            RuntimeCapabilityId::ModelSelectionV2,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        ));
        stale_sdk_active_v2.sdk_gateway = Some(cap(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderUnproven,
        ));
        stale_sdk_active_v2.sdk_probe = SdkGateProbe::HasOperable;
        assert_eq!(
            classify_workspace_login_gate(&stale_sdk_active_v2),
            WorkspaceLoginGateState::Ready
        );
        assert!(has_any_operable_or_ready_source(&stale_sdk_active_v2));

        // Multi-connection Account Bridge with ProviderExpired still probes for operable siblings.
        let mut expired_bridge = base_desktop_inputs();
        expired_bridge.account_bridge = Some(cap(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::ProviderExpired,
        ));
        assert!(needs_bridge_probe(expired_bridge.account_bridge));
        expired_bridge.bridge_probe = BridgeGateProbe::OperableWithModels;
        assert_eq!(
            classify_workspace_login_gate(&expired_bridge),
            WorkspaceLoginGateState::Ready
        );
        expired_bridge.bridge_probe = BridgeGateProbe::NoneOperable;
        assert_eq!(
            classify_workspace_login_gate(&expired_bridge),
            WorkspaceLoginGateState::LoginRequired {
                has_expired_sdk: false,
                sdk_interactive: true,
            }
        );

        // Post-enrollment hint unlocks smoothly across both caps reload and in-flight SDK probe.
        let mut post_enroll = base_desktop_inputs();
        post_enroll.enrolled_syncing_hint = true;
        post_enroll.sdk_gateway = Some(cap(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderUnproven,
        ));
        post_enroll.sdk_probe = SdkGateProbe::Loading;
        assert_eq!(
            classify_workspace_login_gate(&post_enroll),
            WorkspaceLoginGateState::ConnectedCatalogSyncing { sdk_syncing: true }
        );

        // Once unlocked, background caps/probe reloads never flash full-screen UnknownLoading,
        // while settled zero-source states still return cleanly to LoginRequired.
        let mut background_reload = base_desktop_inputs();
        background_reload.unlocked_once = true;
        background_reload.caps_status = RuntimeCapabilitiesStatus::Loading;
        assert_eq!(
            classify_workspace_login_gate(&background_reload),
            WorkspaceLoginGateState::Ready
        );
        let mut settled_disconnect = base_desktop_inputs();
        settled_disconnect.unlocked_once = true;
        assert_eq!(
            classify_workspace_login_gate(&settled_disconnect),
            WorkspaceLoginGateState::LoginRequired {
                has_expired_sdk: false,
                sdk_interactive: true,
            }
        );

        // Blocking classification matches exact opaque overlay states.
        assert!(WorkspaceLoginGateState::UnknownLoading.is_blocking());
        assert!(WorkspaceLoginGateState::UnknownError.is_blocking());
        assert!(
            WorkspaceLoginGateState::LoginRequired {
                has_expired_sdk: false,
                sdk_interactive: true,
            }
            .is_blocking()
        );
        assert!(
            !WorkspaceLoginGateState::ConnectedCatalogSyncing { sdk_syncing: true }.is_blocking()
        );
        assert!(!WorkspaceLoginGateState::BridgeUnprovenCandidate.is_blocking());
        assert!(!WorkspaceLoginGateState::Ready.is_blocking());

        // Route exemption for `/settings/models` unlocks without needing `skipped = true`.
        assert!(is_login_gate_exempt_route("/settings/models"));
        assert!(is_login_gate_exempt_route("/settings/models/edit"));
        assert!(!is_login_gate_exempt_route("/"));
        assert!(!is_login_gate_exempt_route("/settings"));
        let mut exempt = base_desktop_inputs();
        exempt.route_exempt = true;
        assert_eq!(
            classify_workspace_login_gate(&exempt),
            WorkspaceLoginGateState::Ready
        );

        // Skip unlocks until cleared (e.g. on disconnect of last source or principal switch).
        let mut skipped = base_desktop_inputs();
        skipped.skipped = true;
        assert_eq!(
            classify_workspace_login_gate(&skipped),
            WorkspaceLoginGateState::Ready
        );
        Owner::new().with(|| {
            let gate = WorkspaceLoginGateControl::provide();
            assert!(!gate.skipped.get_untracked());
            gate.skip();
            assert!(gate.skipped.get_untracked());
            gate.mark_enrolled_syncing();
            assert!(!gate.skipped.get_untracked());
            assert!(gate.unlocked_once.get_untracked());
            assert!(gate.enrolled_syncing_hint.get_untracked());
        });
    }

    #[test]
    fn manual_onboarding_control_starts_closed_and_opens_only_on_explicit_call() {
        Owner::new().with(|| {
            OnboardingControl::provide();
            let control = use_onboarding();
            assert!(!control.open.get_untracked());
            control.open_guide();
            assert!(control.open.get_untracked());
            assert_eq!(control.step.get_untracked(), OnboardingStep::Account);
            control.dismiss();
            assert!(!control.open.get_untracked());
        });
    }
}
