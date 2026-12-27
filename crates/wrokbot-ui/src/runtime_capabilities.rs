//! Session-scoped runtime-capability directory and shared source surface policy.
//!
//! Reads the authenticated actor's closed `GET /api/me/capabilities` projection once per
//! authenticated workspace mount and refreshes it after model-source mutations.

#[cfg(any(target_arch = "wasm32", test))]
use std::collections::{BTreeMap, BTreeSet};

use leptos::prelude::*;
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilitiesResponse, RuntimeCapabilityEntry, RuntimeCapabilityId,
    RuntimeCapabilityReasonCode, RuntimeCapabilityState,
};
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::sdk_gateway_login::{
    SdkGatewayConnectionState, SdkGatewayConnectionSummary,
};

#[cfg(target_arch = "wasm32")]
use crate::api::{
    list_all_sdk_gateway_model_catalog, list_sdk_gateway_connections, load_runtime_capabilities,
    refresh_sdk_gateway_model_catalog,
};
use crate::features::settings::models::ModelActions;
use crate::i18n::{Locale, td_string};
#[cfg(target_arch = "wasm32")]
use crate::primitives::timing::schedule_timeout;

/// Closed read status for the session-scoped runtime-capability projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuntimeCapabilitiesStatus {
    /// No read has started yet.
    Idle,
    /// A read is currently in flight.
    Loading,
    /// A validated `RuntimeCapabilitiesResponse` is installed.
    Ready,
    /// The last read failed.
    Failed,
}

/// What a model-source section in `/settings/models` is permitted to render and invoke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceSurfacePolicy {
    /// Capability status is still loading; do not issue source requests yet.
    Loading,
    /// Capability read failed; show a single read-only bar with Retry and zero writes.
    LoadFailed,
    /// Host/build/permission/plugin-source gate blocked; collapse to one `.ob-readonly-capability-bar`
    /// with zero write buttons, zero connection requests, and zero catalog requests.
    ReadOnlyBlocked(RuntimeCapabilityReasonCode),
    /// Source is supported on this host and requires or allows interactive management.
    Interactive {
        /// Ready connections may trigger catalog refresh.
        can_refresh_catalog: bool,
        /// No active connection exists yet (`ModelKeyMissing` or unproven bridge onboarding).
        needs_onboarding: bool,
        /// Ready connection exists without a fresh non-empty catalog (`ProviderUnproven`).
        provider_unproven: bool,
        /// Existing connection requires re-authentication (`ProviderExpired | ProviderDisconnected`).
        provider_expired: bool,
        /// Account bridge plugin passed signature/handshake checks and is awaiting 6-connector
        /// real-machine A2-2 evidence (`AccountBridgeSourceUnproven`, `V53-12` / `R494`).
        source_unproven: bool,
    },
}

/// Evaluate the exact Settings surface policy for one model source capability entry.
#[must_use]
pub(crate) const fn source_surface_policy(
    status: RuntimeCapabilitiesStatus,
    entry: Option<RuntimeCapabilityEntry>,
) -> SourceSurfacePolicy {
    let Some(entry) = entry else {
        return match status {
            RuntimeCapabilitiesStatus::Idle | RuntimeCapabilitiesStatus::Loading => {
                SourceSurfacePolicy::Loading
            }
            RuntimeCapabilitiesStatus::Failed | RuntimeCapabilitiesStatus::Ready => {
                SourceSurfacePolicy::LoadFailed
            }
        };
    };
    match (entry.state(), entry.reason_code()) {
        (RuntimeCapabilityState::Ready, RuntimeCapabilityReasonCode::CurrentChecksAvailable) => {
            SourceSurfacePolicy::Interactive {
                can_refresh_catalog: true,
                needs_onboarding: false,
                provider_unproven: false,
                provider_expired: false,
                source_unproven: false,
            }
        }
        (RuntimeCapabilityState::Unconfigured, RuntimeCapabilityReasonCode::ModelKeyMissing) => {
            SourceSurfacePolicy::Interactive {
                can_refresh_catalog: false,
                needs_onboarding: true,
                provider_unproven: false,
                provider_expired: false,
                source_unproven: false,
            }
        }
        (RuntimeCapabilityState::Unavailable, RuntimeCapabilityReasonCode::ProviderUnproven) => {
            SourceSurfacePolicy::Interactive {
                can_refresh_catalog: true,
                needs_onboarding: false,
                provider_unproven: true,
                provider_expired: false,
                source_unproven: false,
            }
        }
        (
            RuntimeCapabilityState::Unavailable,
            RuntimeCapabilityReasonCode::ProviderExpired
            | RuntimeCapabilityReasonCode::ProviderDisconnected,
        ) => SourceSurfacePolicy::Interactive {
            can_refresh_catalog: true,
            needs_onboarding: false,
            provider_unproven: false,
            provider_expired: true,
            source_unproven: false,
        },
        (
            RuntimeCapabilityState::Unavailable,
            RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
        ) => SourceSurfacePolicy::Interactive {
            can_refresh_catalog: true,
            needs_onboarding: true,
            provider_unproven: false,
            provider_expired: false,
            source_unproven: true,
        },
        _ => SourceSurfacePolicy::ReadOnlyBlocked(entry.reason_code()),
    }
}

/// True iff the entry represents the verified-plugin, A2-2-pending candidate state
/// (`AccountBridgeSourceUnproven`, `V53-12` / `R494`).
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn is_account_bridge_source_unproven(
    entry: Option<RuntimeCapabilityEntry>,
) -> bool {
    match entry {
        Some(entry) => matches!(
            (entry.state(), entry.reason_code()),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
            )
        ),
        None => false,
    }
}

/// True iff the v2 model picker may activate on the current host: either `model_selection_v2` is
/// `Ready`, or `model_selection_v2` is only `Unconfigured(ConfigurationMissing)` while the
/// verified Account Bridge is in `AccountBridgeSourceUnproven` candidate mode (`V53-12` / `R494`).
/// Hard-blocked / unsupported / permission-required hosts remain fail-closed (`false`).
#[must_use]
pub(crate) const fn picker_v2_enabled_for_entries(
    v2_entry: Option<RuntimeCapabilityEntry>,
    bridge_entry: Option<RuntimeCapabilityEntry>,
) -> bool {
    let Some(v2) = v2_entry else {
        return false;
    };
    if matches!(v2.state(), RuntimeCapabilityState::Ready) {
        return true;
    }
    if !matches!(
        (v2.state(), v2.reason_code()),
        (
            RuntimeCapabilityState::Unconfigured,
            RuntimeCapabilityReasonCode::ConfigurationMissing,
        )
    ) {
        return false;
    }
    match bridge_entry {
        Some(bridge) => matches!(
            (bridge.state(), bridge.reason_code()),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
            )
        ),
        None => false,
    }
}

/// Honest Home capability status pill state derived strictly from `RuntimeCapabilitiesDirectory`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HomeModelReadiness {
    /// Capabilities have not finished loading (or failed); hide pill to avoid false state.
    Hidden,
    /// At least one model source (`custom`, `sdk_gateway`, or `account_bridge`) is `Ready`.
    Ready,
    /// Capabilities loaded cleanly and no model source is `Ready` yet.
    Unconfigured,
}

const fn entry_is_ready(entry: Option<RuntimeCapabilityEntry>) -> bool {
    match entry {
        Some(entry) => matches!(entry.state(), RuntimeCapabilityState::Ready),
        None => false,
    }
}

/// Derive the honest Home status pill state from `model_selection_v2` and the three model-source
/// capability entries (`>24h` active SDK catalogs or mixed ready+expired connections keep
/// `ModelSelectionV2 == Ready` even while an individual source is `ProviderUnproven`, whereas an
/// unproven Account Bridge alone keeps `ModelSelectionV2 == Unconfigured`).
#[must_use]
pub(crate) const fn home_model_readiness(
    status: RuntimeCapabilitiesStatus,
    selection_v2: Option<RuntimeCapabilityEntry>,
    custom: Option<RuntimeCapabilityEntry>,
    sdk_gateway: Option<RuntimeCapabilityEntry>,
    account_bridge: Option<RuntimeCapabilityEntry>,
) -> HomeModelReadiness {
    if !matches!(status, RuntimeCapabilitiesStatus::Ready) {
        return HomeModelReadiness::Hidden;
    }
    if entry_is_ready(selection_v2)
        || entry_is_ready(custom)
        || entry_is_ready(sdk_gateway)
        || entry_is_ready(account_bridge)
    {
        HomeModelReadiness::Ready
    } else {
        HomeModelReadiness::Unconfigured
    }
}

/// Whether the v2 model picker may load and display catalog entries for a non-custom source.
///
/// Enforces fail-closed gating: blocked, unsupported, missing-release, or missing-key sources
/// never trigger catalog fetches or surface entries in the composer. `AccountBridgeSourceUnproven`
/// is allowed solely as a badged candidate once `picker_v2_available` holds (`V53-12` / `R494`).
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn allow_catalog_in_picker(
    entry: Option<RuntimeCapabilityEntry>,
    model_selection_v2_ready: bool,
) -> bool {
    if !model_selection_v2_ready {
        return false;
    }
    let Some(entry) = entry else {
        return false;
    };
    matches!(
        (entry.state(), entry.reason_code()),
        (
            RuntimeCapabilityState::Ready,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable
        ) | (
            RuntimeCapabilityState::Unavailable,
            RuntimeCapabilityReasonCode::ProviderUnproven
                | RuntimeCapabilityReasonCode::ProviderExpired
                | RuntimeCapabilityReasonCode::ProviderDisconnected
                | RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven
        )
    )
}

/// Select ready, enabled SDK gateway connections that have not yet been auto-refreshed at their
/// current `(connection_id, revision)` in this authenticated session.
///
/// Records every returned `(connection_id, revision)` in `attempted` BEFORE the caller issues any
/// network write, guaranteeing at-most-once auto-refresh with zero failure retry loops.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn select_unproven_sdk_auto_refresh_targets(
    connections: &[SdkGatewayConnectionSummary],
    attempted: &mut BTreeSet<(String, i64)>,
) -> Vec<(String, i64)> {
    let mut targets = Vec::new();
    for conn in connections {
        if conn.state == SdkGatewayConnectionState::Ready && conn.enabled && !conn.needs_login {
            let key = (conn.connection_id.clone(), conn.revision);
            if attempted.insert(key.clone()) {
                targets.push(key);
            }
        }
    }
    targets
}

/// Localized explanation for one closed capability reason code in read-only bars.
#[must_use]
pub(crate) fn capability_reason_text(
    locale: Locale,
    reason: RuntimeCapabilityReasonCode,
) -> &'static str {
    match reason {
        RuntimeCapabilityReasonCode::PlatformUnimplemented
        | RuntimeCapabilityReasonCode::IndependentApiMissing => {
            td_string!(locale, models.capability_unsupported)
        }
        RuntimeCapabilityReasonCode::ReleaseDependencyMissing
        | RuntimeCapabilityReasonCode::ReleaseDependencyUnproven => {
            td_string!(locale, models.capability_release_missing)
        }
        RuntimeCapabilityReasonCode::ProductPermissionRequired
        | RuntimeCapabilityReasonCode::ProductPermissionUnproven
        | RuntimeCapabilityReasonCode::OsPermissionCaptureRequired
        | RuntimeCapabilityReasonCode::OsPermissionAccessibilityRequired
        | RuntimeCapabilityReasonCode::OsPermissionInputRequired
        | RuntimeCapabilityReasonCode::OsPermissionUnproven
        | RuntimeCapabilityReasonCode::OsPermissionExpired
        | RuntimeCapabilityReasonCode::LocalConfirmationRequired
        | RuntimeCapabilityReasonCode::LocalConfirmationPending
        | RuntimeCapabilityReasonCode::LocalConfirmationUnavailable
        | RuntimeCapabilityReasonCode::LocalConfirmationUnproven
        | RuntimeCapabilityReasonCode::LocalConfirmationExpired
        | RuntimeCapabilityReasonCode::PixelConsentRequired
        | RuntimeCapabilityReasonCode::PixelConsentUnproven
        | RuntimeCapabilityReasonCode::PixelConsentExpired => {
            td_string!(locale, models.capability_permission_required)
        }
        RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked => {
            td_string!(locale, models.capability_bridge_blocked)
        }
        RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven => {
            td_string!(locale, models.capability_bridge_unproven)
        }
        RuntimeCapabilityReasonCode::ConfigurationMissing
        | RuntimeCapabilityReasonCode::ConfigurationInvalid
        | RuntimeCapabilityReasonCode::PolicyUnconfigured
        | RuntimeCapabilityReasonCode::PolicyEmpty
        | RuntimeCapabilityReasonCode::PolicyInvalid
        | RuntimeCapabilityReasonCode::ModelKeyMissing => {
            td_string!(locale, models.capability_unconfigured)
        }
        RuntimeCapabilityReasonCode::CurrentChecksAvailable
        | RuntimeCapabilityReasonCode::SupportUnproven
        | RuntimeCapabilityReasonCode::PolicyUnproven
        | RuntimeCapabilityReasonCode::ModelKeyUnproven
        | RuntimeCapabilityReasonCode::ConfigurationUnproven
        | RuntimeCapabilityReasonCode::ComputerSourceMissing
        | RuntimeCapabilityReasonCode::NativeSourceMissing
        | RuntimeCapabilityReasonCode::ScreenSourceMissing
        | RuntimeCapabilityReasonCode::SourceUnproven
        | RuntimeCapabilityReasonCode::SourceExpired
        | RuntimeCapabilityReasonCode::ProviderDisconnected
        | RuntimeCapabilityReasonCode::ProviderUnproven
        | RuntimeCapabilityReasonCode::ProviderExpired => {
            td_string!(locale, models.capability_unavailable)
        }
    }
}

/// Session-wide window (30s) during which newly enrolled `(connection_id, revision)` pairs
/// suppress redundant frontend `POST /refresh` auto-triggers while backend `run_login_task`
/// completes its sole automatic `GET /api/v4/managed-models` refresh (`spec revision R495`).
#[cfg(any(target_arch = "wasm32", test))]
const NEWLY_ENROLLED_AUTO_REFRESH_SUPPRESS_MS: f64 = 30_000.0;

/// Bounded session-scoped read-only catalog polling delays after `Enrolled` (`spec revision R495`).
#[cfg(target_arch = "wasm32")]
const POST_ENROLL_CATALOG_READ_DELAYS_MS: &[i32] = &[350, 700, 1200, 2000, 3000];

/// Filter out connections that are within their post-enrollment backend-refresh suppression window.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
fn filter_unsuppressed_sdk_connections(
    connections: &[SdkGatewayConnectionSummary],
    suppressed_until: &BTreeMap<(String, i64), f64>,
    now_ms: f64,
) -> Vec<SdkGatewayConnectionSummary> {
    connections
        .iter()
        .filter(|conn| {
            let key = (conn.connection_id.to_ascii_lowercase(), conn.revision);
            suppressed_until
                .get(&key)
                .is_none_or(|&until_ms| now_ms >= until_ms)
        })
        .cloned()
        .collect()
}

/// Authenticated-session runtime-capability directory and shared v2 catalog invalidation epoch.
#[derive(Clone, Copy)]
pub(crate) struct RuntimeCapabilitiesDirectory {
    /// Latest validated capability projection from `GET /api/me/capabilities`.
    pub(crate) response: RwSignal<Option<RuntimeCapabilitiesResponse>>,
    /// Current read status.
    pub(crate) status: RwSignal<RuntimeCapabilitiesStatus>,
    /// Monotonic epoch bumped whenever any v2 model catalog source changes.
    pub(crate) v2_catalog_epoch: RwSignal<u64>,
    request_epoch: RwSignal<u64>,
    #[cfg(target_arch = "wasm32")]
    sdk_auto_refreshed: RwSignal<BTreeSet<(String, i64)>>,
    #[cfg(target_arch = "wasm32")]
    sdk_auto_refresh_in_flight: RwSignal<bool>,
    #[cfg(target_arch = "wasm32")]
    sdk_recently_enrolled_until: RwSignal<BTreeMap<(String, i64), f64>>,
    #[cfg(target_arch = "wasm32")]
    sdk_convergence_epoch: RwSignal<u64>,
}

impl RuntimeCapabilitiesDirectory {
    /// Create a session-scoped directory bound to the authenticated workspace mount.
    pub(crate) fn new(model_actions: ModelActions) -> Self {
        let directory = Self {
            response: RwSignal::new(None),
            status: RwSignal::new(RuntimeCapabilitiesStatus::Idle),
            v2_catalog_epoch: RwSignal::new(0),
            request_epoch: RwSignal::new(0),
            #[cfg(target_arch = "wasm32")]
            sdk_auto_refreshed: RwSignal::new(BTreeSet::new()),
            #[cfg(target_arch = "wasm32")]
            sdk_auto_refresh_in_flight: RwSignal::new(false),
            #[cfg(target_arch = "wasm32")]
            sdk_recently_enrolled_until: RwSignal::new(BTreeMap::new()),
            #[cfg(target_arch = "wasm32")]
            sdk_convergence_epoch: RwSignal::new(0),
        };
        #[cfg(target_arch = "wasm32")]
        directory.reload();
        Effect::new(move |_| {
            if model_actions.revision.get() > 0 {
                directory.bump_v2_catalog();
                directory.reload();
            }
        });
        directory
    }

    /// Re-read `GET /api/me/capabilities`, ignoring stale in-flight replies.
    pub(crate) fn reload(self) {
        let Some(epoch) = self.request_epoch.get_untracked().checked_add(1) else {
            self.status.set(RuntimeCapabilitiesStatus::Failed);
            return;
        };
        self.request_epoch.set(epoch);
        self.status.set(RuntimeCapabilitiesStatus::Loading);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local(async move {
            let result = load_runtime_capabilities().await;
            self.complete(epoch, result);
        });
        #[cfg(not(target_arch = "wasm32"))]
        self.complete(epoch, Err(crate::api::ApiError::Unavailable));
    }

    fn complete(
        self,
        epoch: u64,
        result: Result<RuntimeCapabilitiesResponse, crate::api::ApiError>,
    ) -> bool {
        if self.request_epoch.try_get_untracked() != Some(epoch) {
            return false;
        }
        match result {
            Ok(projection) => {
                _ = self.response.try_set(Some(projection));
                _ = self.status.try_set(RuntimeCapabilitiesStatus::Ready);
            }
            Err(_) => {
                _ = self.status.try_set(RuntimeCapabilitiesStatus::Failed);
            }
        }
        true
    }

    /// Notify mounted v2 model pickers and settings sections to re-read their catalogs.
    pub(crate) fn bump_v2_catalog(self) {
        self.v2_catalog_epoch
            .try_update(|value| *value = value.saturating_add(1));
    }

    /// Look up one capability entry reactively.
    pub(crate) fn entry(self, id: RuntimeCapabilityId) -> Option<RuntimeCapabilityEntry> {
        self.response.with(|response| {
            response
                .as_ref()
                .and_then(|res| res.capabilities().iter().find(|entry| entry.id() == id))
                .copied()
        })
    }

    /// Look up one capability entry without tracking reactive dependencies.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn entry_untracked(self, id: RuntimeCapabilityId) -> Option<RuntimeCapabilityEntry> {
        self.response.with_untracked(|response| {
            response
                .as_ref()
                .and_then(|res| res.capabilities().iter().find(|entry| entry.id() == id))
                .copied()
        })
    }

    /// True iff `model_selection_v2` is projected as `Ready` on the current host.
    pub(crate) fn model_selection_v2_ready(self) -> bool {
        self.entry(RuntimeCapabilityId::ModelSelectionV2)
            .is_some_and(|entry| entry.state() == RuntimeCapabilityState::Ready)
    }

    /// Non-reactive variant of `model_selection_v2_ready`.
    #[cfg(test)]
    pub(crate) fn model_selection_v2_ready_untracked(self) -> bool {
        self.entry_untracked(RuntimeCapabilityId::ModelSelectionV2)
            .is_some_and(|entry| entry.state() == RuntimeCapabilityState::Ready)
    }

    /// True iff the v2 picker should activate (either `model_selection_v2 == Ready`, or
    /// `Unconfigured(ConfigurationMissing)` paired with verified `AccountBridgeSourceUnproven`).
    pub(crate) fn picker_v2_enabled(self) -> bool {
        picker_v2_enabled_for_entries(
            self.entry(RuntimeCapabilityId::ModelSelectionV2),
            self.entry(RuntimeCapabilityId::ModelAccountBridge),
        )
    }

    /// Non-reactive variant of `picker_v2_enabled`.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn picker_v2_enabled_untracked(self) -> bool {
        picker_v2_enabled_for_entries(
            self.entry_untracked(RuntimeCapabilityId::ModelSelectionV2),
            self.entry_untracked(RuntimeCapabilityId::ModelAccountBridge),
        )
    }

    /// Honest Home model-readiness pill state bound to `GET /api/me/capabilities`.
    pub(crate) fn home_readiness(self) -> HomeModelReadiness {
        home_model_readiness(
            self.status.get(),
            self.entry(RuntimeCapabilityId::ModelSelectionV2),
            self.entry(RuntimeCapabilityId::ModelCustomV1),
            self.entry(RuntimeCapabilityId::ModelSdkGateway),
            self.entry(RuntimeCapabilityId::ModelAccountBridge),
        )
    }

    /// Record a newly enrolled SDK gateway connection across the entire authenticated session:
    /// 1. Suppresses redundant frontend `POST /refresh` auto-triggers for 30s across `/settings/models`,
    ///    Account Card, Onboarding, and the v2 model picker while backend `run_login_task` finishes
    ///    its sole automatic `GET /api/v4/managed-models` refresh;
    /// 2. Drives bounded session-scoped read-only catalog convergence that survives closing modals
    ///    or navigating routes, without allocating detached `UnsyncCallback` arena nodes (`spec revision R495`).
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn record_sdk_gateway_enrolled_syncing(
        self,
        connection_id: String,
        revision: Option<i64>,
    ) {
        let now_ms = js_sys::Date::now();
        if let Some(rev) = revision {
            let key = (connection_id.to_ascii_lowercase(), rev);
            _ = self.sdk_recently_enrolled_until.try_update(|map| {
                map.retain(|_, until_ms| *until_ms > now_ms);
                map.insert(key, now_ms + NEWLY_ENROLLED_AUTO_REFRESH_SUPPRESS_MS);
            });
        }
        self.bump_v2_catalog();
        self.reload();

        let Some(epoch) = self
            .sdk_convergence_epoch
            .try_get_untracked()
            .map(|value| value.saturating_add(1))
        else {
            return;
        };
        _ = self.sdk_convergence_epoch.try_set(epoch);
        self.schedule_post_enroll_convergence_step(connection_id, 0, epoch);
    }

    #[cfg(target_arch = "wasm32")]
    fn schedule_post_enroll_convergence_step(
        self,
        enrolled_connection_id: String,
        step_index: usize,
        expected_epoch: u64,
    ) {
        let Some(&delay_ms) = POST_ENROLL_CATALOG_READ_DELAYS_MS.get(step_index) else {
            return;
        };
        schedule_timeout(delay_ms, move || {
            if self.sdk_convergence_epoch.try_get_untracked() != Some(expected_epoch) {
                return;
            }
            leptos::task::spawn_local(async move {
                if self.sdk_convergence_epoch.try_get_untracked() != Some(expected_epoch) {
                    return;
                }
                let has_enabled_entries =
                    list_all_sdk_gateway_model_catalog()
                        .await
                        .is_ok_and(|entries| {
                            entries.iter().any(|entry| {
                                entry.enabled
                                    && entry
                                        .connection_id
                                        .eq_ignore_ascii_case(&enrolled_connection_id)
                            })
                        });
                if self.sdk_convergence_epoch.try_get_untracked() != Some(expected_epoch) {
                    return;
                }
                if has_enabled_entries {
                    self.bump_v2_catalog();
                    self.reload();
                } else {
                    self.schedule_post_enroll_convergence_step(
                        enrolled_connection_id,
                        step_index + 1,
                        expected_epoch,
                    );
                }
            });
        });
    }

    /// Guarded one-shot SDK gateway catalog auto-refresh for known connections when the
    /// `model_sdk_gateway` capability is `ProviderUnproven` (or when an active connection has no
    /// cached models yet). Never retries on error, and respects session-wide post-enrollment
    /// suppression (`spec revision R495`).
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn maybe_auto_refresh_sdk_gateway_connections(
        self,
        connections: &[SdkGatewayConnectionSummary],
    ) {
        let now_ms = js_sys::Date::now();
        let unsuppressed = self
            .sdk_recently_enrolled_until
            .try_update(|map| {
                map.retain(|_, until_ms| *until_ms > now_ms);
                filter_unsuppressed_sdk_connections(connections, map, now_ms)
            })
            .unwrap_or_else(|| connections.to_vec());
        let targets = self
            .sdk_auto_refreshed
            .try_update(|attempted| {
                select_unproven_sdk_auto_refresh_targets(&unsuppressed, attempted)
            })
            .unwrap_or_default();
        if targets.is_empty() {
            return;
        }
        leptos::task::spawn_local(async move {
            let mut any_ok = false;
            for (connection_id, revision) in targets {
                if refresh_sdk_gateway_model_catalog(&connection_id, revision)
                    .await
                    .is_ok()
                {
                    any_ok = true;
                }
            }
            if any_ok {
                self.bump_v2_catalog();
                self.reload();
            }
        });
    }

    /// Guarded one-shot SDK gateway auto-refresh triggered when opening a v2 model picker while
    /// `model_sdk_gateway == (Unavailable, ProviderUnproven)`.
    pub(crate) fn maybe_auto_refresh_sdk_gateway_from_picker(self) {
        #[cfg(target_arch = "wasm32")]
        {
            let unproven = self
                .entry_untracked(RuntimeCapabilityId::ModelSdkGateway)
                .is_some_and(|entry| {
                    entry.state() == RuntimeCapabilityState::Unavailable
                        && entry.reason_code() == RuntimeCapabilityReasonCode::ProviderUnproven
                });
            if !unproven || self.sdk_auto_refresh_in_flight.get_untracked() {
                return;
            }
            self.sdk_auto_refresh_in_flight.set(true);
            leptos::task::spawn_local(async move {
                let list = list_sdk_gateway_connections().await;
                _ = self.sdk_auto_refresh_in_flight.try_set(false);
                if let Ok(list) = list {
                    self.maybe_auto_refresh_sdk_gateway_connections(&list.connections);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::runtime_capabilities::{
        ORDERED_RUNTIME_CAPABILITY_IDS, RuntimeCapabilityHostMode,
    };

    use super::*;

    fn entry(
        id: RuntimeCapabilityId,
        reason: RuntimeCapabilityReasonCode,
    ) -> RuntimeCapabilityEntry {
        RuntimeCapabilityEntry::try_new(id, reason.state(), reason).expect("closed state/reason")
    }

    #[test]
    fn source_surface_policy_matches_truth_table_for_every_blocker_and_interactive_state() {
        assert_eq!(
            source_surface_policy(RuntimeCapabilitiesStatus::Idle, None),
            SourceSurfacePolicy::Loading
        );
        assert_eq!(
            source_surface_policy(RuntimeCapabilitiesStatus::Loading, None),
            SourceSurfacePolicy::Loading
        );
        assert_eq!(
            source_surface_policy(RuntimeCapabilitiesStatus::Failed, None),
            SourceSurfacePolicy::LoadFailed
        );

        // Ready -> full interactive
        assert_eq!(
            source_surface_policy(
                RuntimeCapabilitiesStatus::Ready,
                Some(entry(
                    RuntimeCapabilityId::ModelSdkGateway,
                    RuntimeCapabilityReasonCode::CurrentChecksAvailable,
                )),
            ),
            SourceSurfacePolicy::Interactive {
                can_refresh_catalog: true,
                needs_onboarding: false,
                provider_unproven: false,
                provider_expired: false,
                source_unproven: false,
            }
        );

        // ModelKeyMissing -> onboarding interactive (no catalog refresh yet)
        assert_eq!(
            source_surface_policy(
                RuntimeCapabilitiesStatus::Ready,
                Some(entry(
                    RuntimeCapabilityId::ModelSdkGateway,
                    RuntimeCapabilityReasonCode::ModelKeyMissing,
                )),
            ),
            SourceSurfacePolicy::Interactive {
                can_refresh_catalog: false,
                needs_onboarding: true,
                provider_unproven: false,
                provider_expired: false,
                source_unproven: false,
            }
        );

        // ProviderUnproven -> interactive with catalog refresh enabled
        assert_eq!(
            source_surface_policy(
                RuntimeCapabilitiesStatus::Ready,
                Some(entry(
                    RuntimeCapabilityId::ModelSdkGateway,
                    RuntimeCapabilityReasonCode::ProviderUnproven,
                )),
            ),
            SourceSurfacePolicy::Interactive {
                can_refresh_catalog: true,
                needs_onboarding: false,
                provider_unproven: true,
                provider_expired: false,
                source_unproven: false,
            }
        );

        // ProviderExpired / ProviderDisconnected -> interactive re-login/disconnect
        for reason in [
            RuntimeCapabilityReasonCode::ProviderExpired,
            RuntimeCapabilityReasonCode::ProviderDisconnected,
        ] {
            assert_eq!(
                source_surface_policy(
                    RuntimeCapabilitiesStatus::Ready,
                    Some(entry(RuntimeCapabilityId::ModelSdkGateway, reason)),
                ),
                SourceSurfacePolicy::Interactive {
                    can_refresh_catalog: true,
                    needs_onboarding: false,
                    provider_unproven: false,
                    provider_expired: true,
                    source_unproven: false,
                }
            );
        }

        // AccountBridgeSourceUnproven -> interactive candidate mode with unclosable Caution banner
        assert_eq!(
            source_surface_policy(
                RuntimeCapabilitiesStatus::Ready,
                Some(entry(
                    RuntimeCapabilityId::ModelAccountBridge,
                    RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
                )),
            ),
            SourceSurfacePolicy::Interactive {
                can_refresh_catalog: true,
                needs_onboarding: true,
                provider_unproven: false,
                provider_expired: false,
                source_unproven: true,
            }
        );

        // All hard-blocked reasons collapse to ReadOnlyBlocked (zero writes, zero reads)
        for (id, reason) in [
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::PlatformUnimplemented,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::IndependentApiMissing,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::SupportUnproven,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ReleaseDependencyMissing,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ReleaseDependencyUnproven,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ProductPermissionRequired,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ProductPermissionUnproven,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ModelKeyUnproven,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ConfigurationMissing,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ConfigurationInvalid,
            ),
            (
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ConfigurationUnproven,
            ),
            (
                RuntimeCapabilityId::ModelAccountBridge,
                RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked,
            ),
            (
                RuntimeCapabilityId::ModelAccountBridge,
                RuntimeCapabilityReasonCode::ReleaseDependencyMissing,
            ),
        ] {
            assert_eq!(
                source_surface_policy(RuntimeCapabilitiesStatus::Ready, Some(entry(id, reason))),
                SourceSurfacePolicy::ReadOnlyBlocked(reason),
                "{id:?} / {reason:?}"
            );
            for locale in [Locale::en, Locale::zh_CN, Locale::ja, Locale::ko] {
                assert!(!capability_reason_text(locale, reason).is_empty());
            }
        }
    }

    #[test]
    fn allow_catalog_in_picker_enforces_v2_ready_and_source_preconditions() {
        let ready_sdk = entry(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        );
        let unproven_sdk = entry(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderUnproven,
        );
        let expired_sdk = entry(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderExpired,
        );
        let unproven_bridge = entry(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
        );
        assert!(allow_catalog_in_picker(Some(ready_sdk), true));
        assert!(allow_catalog_in_picker(Some(unproven_sdk), true));
        assert!(allow_catalog_in_picker(Some(expired_sdk), true));
        assert!(allow_catalog_in_picker(Some(unproven_bridge), true));
        assert!(!allow_catalog_in_picker(Some(unproven_bridge), false));
        assert!(!allow_catalog_in_picker(Some(ready_sdk), false));
        assert!(!allow_catalog_in_picker(None, true));
        assert!(is_account_bridge_source_unproven(Some(unproven_bridge)));
        assert!(!is_account_bridge_source_unproven(Some(ready_sdk)));

        for blocked in [
            entry(
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::ModelKeyMissing,
            ),
            entry(
                RuntimeCapabilityId::ModelSdkGateway,
                RuntimeCapabilityReasonCode::IndependentApiMissing,
            ),
            entry(
                RuntimeCapabilityId::ModelAccountBridge,
                RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked,
            ),
            entry(
                RuntimeCapabilityId::ModelAccountBridge,
                RuntimeCapabilityReasonCode::ReleaseDependencyMissing,
            ),
        ] {
            assert!(!allow_catalog_in_picker(Some(blocked), true), "{blocked:?}");
        }
    }

    #[test]
    fn picker_v2_and_home_readiness_stay_honest_for_unproven_bridge_and_blocked_hosts() {
        let v2_ready = entry(
            RuntimeCapabilityId::ModelSelectionV2,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        );
        let v2_unconf = entry(
            RuntimeCapabilityId::ModelSelectionV2,
            RuntimeCapabilityReasonCode::ConfigurationMissing,
        );
        let v2_unsupported = entry(
            RuntimeCapabilityId::ModelSelectionV2,
            RuntimeCapabilityReasonCode::PlatformUnimplemented,
        );
        let bridge_unproven = entry(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
        );
        let bridge_blocked = entry(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked,
        );
        let sdk_ready = entry(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        );
        let sdk_missing = entry(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ModelKeyMissing,
        );
        let custom_missing = entry(
            RuntimeCapabilityId::ModelCustomV1,
            RuntimeCapabilityReasonCode::ModelKeyMissing,
        );

        assert!(picker_v2_enabled_for_entries(Some(v2_ready), None));
        assert!(picker_v2_enabled_for_entries(
            Some(v2_unconf),
            Some(bridge_unproven)
        ));
        assert!(!picker_v2_enabled_for_entries(
            Some(v2_unconf),
            Some(bridge_blocked)
        ));
        assert!(!picker_v2_enabled_for_entries(
            Some(v2_unsupported),
            Some(bridge_unproven)
        ));
        assert!(!picker_v2_enabled_for_entries(None, Some(bridge_unproven)));

        assert_eq!(
            home_model_readiness(
                RuntimeCapabilitiesStatus::Loading,
                Some(v2_ready),
                None,
                Some(sdk_ready),
                None,
            ),
            HomeModelReadiness::Hidden
        );
        assert_eq!(
            home_model_readiness(
                RuntimeCapabilitiesStatus::Ready,
                Some(v2_ready),
                Some(custom_missing),
                Some(sdk_ready),
                Some(bridge_unproven),
            ),
            HomeModelReadiness::Ready
        );
        // Active >24h SDK catalog projects ModelSelectionV2=Ready with ProviderUnproven source;
        // Home must honestly report Ready instead of "no models configured".
        let sdk_stale = entry(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderUnproven,
        );
        assert_eq!(
            home_model_readiness(
                RuntimeCapabilitiesStatus::Ready,
                Some(v2_ready),
                Some(custom_missing),
                Some(sdk_stale),
                Some(bridge_unproven),
            ),
            HomeModelReadiness::Ready
        );
        // Unproven bridge alone never pretends M0 ready status on Home.
        assert_eq!(
            home_model_readiness(
                RuntimeCapabilitiesStatus::Ready,
                Some(v2_unconf),
                Some(custom_missing),
                Some(sdk_missing),
                Some(bridge_unproven),
            ),
            HomeModelReadiness::Unconfigured
        );
    }

    #[test]
    fn unproven_auto_refresh_selects_only_ready_enabled_connections_once_per_revision() {
        let ready = SdkGatewayConnectionSummary {
            connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
            revision: 1,
            name: "Work".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: true,
            needs_login: false,
        };
        let needs_login = SdkGatewayConnectionSummary {
            connection_id: "11234567-89ab-4def-8123-456789abcdef".to_owned(),
            revision: 1,
            name: "Expired".to_owned(),
            state: SdkGatewayConnectionState::AuthRequired,
            enabled: true,
            needs_login: true,
        };
        let disabled = SdkGatewayConnectionSummary {
            connection_id: "21234567-89ab-4def-8123-456789abcdef".to_owned(),
            revision: 1,
            name: "Off".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: false,
            needs_login: false,
        };
        let mut attempted = BTreeSet::new();
        let list = [ready.clone(), needs_login, disabled];
        let first = select_unproven_sdk_auto_refresh_targets(&list, &mut attempted);
        assert_eq!(first, vec![(ready.connection_id.clone(), 1)]);
        // Repeating on the same (id, revision) never retries.
        let second = select_unproven_sdk_auto_refresh_targets(&list, &mut attempted);
        assert!(second.is_empty());
        // Advancing the connection revision permits one fresh auto-refresh.
        let mut revised = ready;
        revised.revision = 2;
        let third = select_unproven_sdk_auto_refresh_targets(&[revised], &mut attempted);
        assert_eq!(
            third,
            vec![("01234567-89ab-4def-8123-456789abcdef".to_owned(), 2)]
        );
    }

    #[test]
    fn directory_complete_ignores_stale_epochs_and_projects_v2_readiness() {
        Owner::new().with(|| {
            let dir = RuntimeCapabilitiesDirectory {
                response: RwSignal::new(None),
                status: RwSignal::new(RuntimeCapabilitiesStatus::Idle),
                v2_catalog_epoch: RwSignal::new(0),
                request_epoch: RwSignal::new(2),
            };
            let entries = ORDERED_RUNTIME_CAPABILITY_IDS.map(|id| {
                let reason = match id {
                    RuntimeCapabilityId::ModelSelectionV2
                    | RuntimeCapabilityId::ModelSdkGateway => {
                        RuntimeCapabilityReasonCode::CurrentChecksAvailable
                    }
                    _ => RuntimeCapabilityReasonCode::IndependentApiMissing,
                };
                entry(id, reason)
            });
            let response = RuntimeCapabilitiesResponse::try_new(
                RuntimeCapabilityHostMode::DesktopLocal,
                "rev-1".to_owned(),
                entries,
            )
            .expect("valid capabilities response");

            assert!(!dir.complete(1, Ok(response.clone())));
            assert!(!dir.model_selection_v2_ready_untracked());
            assert!(!dir.picker_v2_enabled_untracked());

            assert!(dir.complete(2, Ok(response)));
            assert_eq!(dir.status.get_untracked(), RuntimeCapabilitiesStatus::Ready);
            assert!(dir.model_selection_v2_ready_untracked());
            assert!(dir.picker_v2_enabled_untracked());
            assert_eq!(
                dir.entry_untracked(RuntimeCapabilityId::ModelSdkGateway)
                    .map(RuntimeCapabilityEntry::state),
                Some(RuntimeCapabilityState::Ready)
            );
        });
    }

    #[test]
    fn session_post_enroll_suppression_filters_exact_connection_until_window_expires() {
        let conn_a = SdkGatewayConnectionSummary {
            connection_id: "01950000-0000-7000-8000-000000000001".to_owned(),
            revision: 1,
            name: "Acosmi".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: true,
            needs_login: false,
        };
        let conn_a_rev2 = SdkGatewayConnectionSummary {
            revision: 2,
            ..conn_a.clone()
        };
        let conn_b = SdkGatewayConnectionSummary {
            connection_id: "01950000-0000-7000-8000-000000000002".to_owned(),
            ..conn_a.clone()
        };
        let mut suppressed = BTreeMap::new();
        suppressed.insert(
            (conn_a.connection_id.to_ascii_lowercase(), 1),
            10_000.0 + NEWLY_ENROLLED_AUTO_REFRESH_SUPPRESS_MS,
        );

        let all = [conn_a.clone(), conn_a_rev2.clone(), conn_b.clone()];
        let during = filter_unsuppressed_sdk_connections(&all, &suppressed, 20_000.0);
        assert_eq!(during, vec![conn_a_rev2.clone(), conn_b.clone()]);

        let after = filter_unsuppressed_sdk_connections(
            &all,
            &suppressed,
            10_000.0 + NEWLY_ENROLLED_AUTO_REFRESH_SUPPRESS_MS,
        );
        assert_eq!(after.len(), 3);
    }
}
