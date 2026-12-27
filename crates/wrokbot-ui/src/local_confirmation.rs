//! Desktop macOS local system confirmation (`GET`/`POST /api/me/local-confirmation`) and
//! global re-confirmation dialog. Never replays a failed write automatically; re-confirmation
//! always clears mounted `SecretInput` buffers before prompting the host OS.

use leptos::prelude::*;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::desktop::local_confirmation::{
    LocalConfirmationOutcome, LocalConfirmationReceipt,
};
use openmybot_contracts::desktop::local_confirmation::{
    LocalConfirmationState, LocalConfirmationStatus,
};
use openmybot_contracts::runtime_capabilities::{RuntimeCapabilityEntry, RuntimeCapabilityState};

#[cfg(target_arch = "wasm32")]
use openmybot_contracts::desktop::local_confirmation::LOCAL_CONFIRMATION_PATH;

use crate::api::ApiError;
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, Dialog, DialogBody, DialogContent, DialogFooter, Notice,
    NoticePresentation, NoticeTone, SecretInputController,
};
#[cfg(target_arch = "wasm32")]
use crate::runtime_capabilities::RuntimeCapabilitiesDirectory;

#[cfg(any(target_arch = "wasm32", test))]
const MAX_CONFIRMATION_BODY_BYTES: usize = 4 * 1024;

/// Closed outcome of one explicit `POST /api/me/local-confirmation` attempt.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalConfirmationAttempt {
    /// Host installed a fresh confirmation grant for this window (`200`, `outcome == confirmed`).
    Confirmed { remaining_seconds: u32 },
    /// User cancelled the OS dialog (`200`, `outcome == cancelled`).
    Cancelled { remaining_seconds: u32 },
    /// Another confirmation is already in flight or winding down (`409`).
    Conflict,
    /// Host window is unfocused or local confirmation is temporarily unavailable (`503`).
    Unavailable,
    /// Network failure, unexpected status, or malformed receipt.
    Failed,
}

/// Classify a `POST /api/me/local-confirmation` HTTP reply strictly per contract.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn classify_local_confirmation_post(
    status: u16,
    body: &str,
) -> LocalConfirmationAttempt {
    match status {
        200 => {
            if body.len() > MAX_CONFIRMATION_BODY_BYTES {
                return LocalConfirmationAttempt::Failed;
            }
            match serde_json::from_str::<LocalConfirmationReceipt>(body) {
                Ok(LocalConfirmationReceipt {
                    outcome: LocalConfirmationOutcome::Confirmed,
                    remaining_seconds,
                }) => LocalConfirmationAttempt::Confirmed { remaining_seconds },
                Ok(LocalConfirmationReceipt {
                    outcome: LocalConfirmationOutcome::Cancelled,
                    remaining_seconds,
                }) => LocalConfirmationAttempt::Cancelled { remaining_seconds },
                Err(_) => LocalConfirmationAttempt::Failed,
            }
        }
        409 => LocalConfirmationAttempt::Conflict,
        503 => LocalConfirmationAttempt::Unavailable,
        _ => LocalConfirmationAttempt::Failed,
    }
}

/// Only an explicit new `POST` restores availability after a 120s timeout (`Unavailable`),
/// so the trigger button must stay enabled in every state except while a `POST` is in flight.
#[must_use]
pub(crate) const fn can_trigger_confirmation(
    in_flight: bool,
    _status: Option<LocalConfirmationStatus>,
) -> bool {
    !in_flight
}

/// Show a proactive trigger in `AccountMenu` only on the desktop host when local confirmation
/// currently requires attention (`PermissionRequired` or `Unavailable`).
#[must_use]
pub(crate) fn account_menu_shows_local_confirmation(
    is_tauri: bool,
    entry: Option<RuntimeCapabilityEntry>,
) -> bool {
    is_tauri
        && entry.is_some_and(|capability| {
            matches!(
                capability.state(),
                RuntimeCapabilityState::PermissionRequired | RuntimeCapabilityState::Unavailable
            )
        })
}

/// Mount-scoped handle for opening the global local confirmation dialog, zeroizing mounted
/// `SecretInput` controls before re-confirmation, and notifying views when confirmation succeeds
/// (`confirmed_epoch`, never auto-replaying any failed write).
#[derive(Clone, Copy)]
pub(crate) struct LocalConfirmationControl {
    open: RwSignal<bool>,
    clear_secrets_epoch: RwSignal<u64>,
    confirmed_epoch: RwSignal<u64>,
}

impl LocalConfirmationControl {
    pub(crate) fn new() -> Self {
        Self {
            open: RwSignal::new(false),
            clear_secrets_epoch: RwSignal::new(0),
            confirmed_epoch: RwSignal::new(0),
        }
    }

    pub(crate) fn is_open(self) -> RwSignal<bool> {
        self.open
    }

    /// Reactive monotonic epoch incremented only after `POST /api/me/local-confirmation` confirms.
    /// Consumers use this strictly to clear stale "confirmation required" notices — NEVER to
    /// auto-replay failed writes (`UI spec v5.3`).
    #[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
    pub(crate) fn confirmed_epoch(self) -> RwSignal<u64> {
        self.confirmed_epoch
    }

    /// Record a confirmed local-confirmation receipt without replaying any action.
    #[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
    pub(crate) fn mark_confirmed(self) {
        self.confirmed_epoch
            .try_update(|epoch| *epoch = epoch.saturating_add(1));
    }

    /// Zeroize mounted `SecretInput` buffers and open the local confirmation dialog.
    pub(crate) fn prompt(self) {
        self.clear_secrets_epoch
            .try_update(|epoch| *epoch = epoch.saturating_add(1));
        self.open.try_set(true);
    }

    /// Zeroize mounted `SecretInput` buffers without changing visibility.
    pub(crate) fn clear_secrets(self) {
        self.clear_secrets_epoch
            .try_update(|epoch| *epoch = epoch.saturating_add(1));
    }

    pub(crate) fn close(self) {
        self.open.try_set(false);
    }
}

/// Open the local confirmation dialog only on the desktop Tauri host when a write failed with
/// `LocalConfirmationRequired`. On Web/Server hosts, clear mounted `SecretInput` buffers without
/// opening the desktop OS confirmation modal so the page owns its session-freshness notice.
pub(crate) fn prompt_if_required_for_host(
    control: Option<LocalConfirmationControl>,
    error: ApiError,
    is_tauri: bool,
) {
    if error == ApiError::LocalConfirmationRequired
        && let Some(control) = control
    {
        if is_tauri {
            control.prompt();
        } else {
            control.clear_secrets();
        }
    }
}

/// Open the local confirmation dialog when a write failed with `LocalConfirmationRequired`.
pub(crate) fn prompt_if_required(control: Option<LocalConfirmationControl>, error: ApiError) {
    #[cfg(target_arch = "wasm32")]
    let is_tauri = crate::api::desktop_transport::is_tauri_host();
    #[cfg(not(target_arch = "wasm32"))]
    let is_tauri = false;
    prompt_if_required_for_host(control, error, is_tauri);
}

/// Clear one `SecretInputController` whenever local confirmation is triggered so stale secrets
/// never remain in the DOM across OS re-confirmation.
#[inline(never)]
pub(crate) fn clear_secret_on_local_confirmation(secret: SecretInputController) {
    let Some(control) = use_context::<LocalConfirmationControl>() else {
        return;
    };
    Effect::new(move |previous: Option<u64>| {
        let epoch = control.clear_secrets_epoch.get();
        if previous.is_some() && previous != Some(epoch) {
            secret.clear();
        }
        epoch
    });
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn load_status()
-> std::pin::Pin<Box<dyn std::future::Future<Output = Result<LocalConfirmationStatus, ApiError>>>> {
    Box::pin(async {
        use crate::api::request::Request;
        let response = Request::send(Request::get(LOCAL_CONFIRMATION_PATH)).await?;
        if response.status() != 200 {
            return Err(crate::api::response_error(&response).await);
        }
        Request::decode::<LocalConfirmationStatus>(&response).await
    })
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn post_confirmation()
-> std::pin::Pin<Box<dyn std::future::Future<Output = LocalConfirmationAttempt>>> {
    Box::pin(async {
        use crate::api::request::Request;
        // Empty query and empty body are required by the desktop local-confirmation contract.
        let Ok(response) = Request::send(Request::post(LOCAL_CONFIRMATION_PATH)).await else {
            return LocalConfirmationAttempt::Failed;
        };
        let status = response.status();
        if status == 200 {
            let body = crate::api::request::read_body(&response)
                .await
                .unwrap_or_default();
            return classify_local_confirmation_post(status, &body);
        }
        classify_local_confirmation_post(status, "")
    })
}

fn dialog_notice(
    locale: Locale,
    status: Option<LocalConfirmationStatus>,
    outcome: Option<LocalConfirmationAttempt>,
) -> Option<(NoticeTone, &'static str)> {
    if let Some(attempt) = outcome {
        return Some(match attempt {
            LocalConfirmationAttempt::Confirmed { .. } => (
                NoticeTone::Success,
                td_string!(locale, local_confirmation.confirmed_resubmit),
            ),
            LocalConfirmationAttempt::Cancelled { .. } => (
                NoticeTone::Caution,
                td_string!(locale, local_confirmation.cancelled),
            ),
            LocalConfirmationAttempt::Conflict => (
                NoticeTone::Caution,
                td_string!(locale, local_confirmation.conflict),
            ),
            LocalConfirmationAttempt::Unavailable => (
                NoticeTone::Error,
                td_string!(locale, local_confirmation.unavailable),
            ),
            LocalConfirmationAttempt::Failed => (
                NoticeTone::Error,
                td_string!(locale, local_confirmation.failed),
            ),
        });
    }
    match status.map(|current| current.state) {
        Some(LocalConfirmationState::Unavailable) => Some((
            NoticeTone::Caution,
            td_string!(locale, local_confirmation.status_unavailable),
        )),
        Some(LocalConfirmationState::Pending) => Some((
            NoticeTone::Status,
            td_string!(locale, local_confirmation.status_pending),
        )),
        _ => None,
    }
}

#[inline(never)]
fn inline_notice(tone: NoticeTone, text: &'static str) -> AnyView {
    view! {
        <Notice tone presentation=NoticePresentation::Inline>
            {text}
        </Notice>
    }
    .into_any()
}

/// Global local-confirmation modal mounted inside `AppLayout`.
#[component]
pub(crate) fn LocalConfirmationDialog() -> impl IntoView {
    let i18n = use_i18n();
    let control = use_context::<LocalConfirmationControl>().unwrap_or_else(|| {
        let created = LocalConfirmationControl::new();
        provide_context(created);
        created
    });

    view! {
        <Dialog id="local-confirmation-dialog" open=control.is_open()>
            <DialogContent
                title=move || t_string!(i18n, local_confirmation.title).to_owned()
                description=move || t_string!(i18n, local_confirmation.description).to_owned()
            >
                <Show when=move || control.is_open().get()>
                    <LocalConfirmationBody control />
                </Show>
            </DialogContent>
        </Dialog>
    }
}

#[component]
fn LocalConfirmationBody(control: LocalConfirmationControl) -> impl IntoView {
    let i18n = use_i18n();
    #[cfg(target_arch = "wasm32")]
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let status = RwSignal::new(None::<LocalConfirmationStatus>);
    let in_flight = RwSignal::new(false);
    let outcome = RwSignal::new(None::<LocalConfirmationAttempt>);

    #[cfg(target_arch = "wasm32")]
    leptos::task::spawn_local_scoped_with_cancellation(async move {
        if let Ok(current) = load_status().await {
            status.try_set(Some(current));
        }
    });

    let confirm = move |_| {
        if !can_trigger_confirmation(in_flight.get_untracked(), status.get_untracked()) {
            return;
        }
        in_flight.set(true);
        outcome.set(None);
        #[cfg(target_arch = "wasm32")]
        {
            control.clear_secrets();
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let result = post_confirmation().await;
                in_flight.try_set(false);
                outcome.try_set(Some(result));
                if let LocalConfirmationAttempt::Confirmed { remaining_seconds } = result {
                    status.try_set(Some(LocalConfirmationStatus {
                        state: LocalConfirmationState::Fresh,
                        remaining_seconds,
                    }));
                    control.mark_confirmed();
                    if let Some(caps) = caps {
                        caps.reload();
                    }
                } else if let Ok(current) = load_status().await {
                    status.try_set(Some(current));
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            in_flight.set(false);
            outcome.set(Some(LocalConfirmationAttempt::Failed));
        }
    };

    let trigger_disabled =
        Signal::derive(move || !can_trigger_confirmation(in_flight.get(), status.get()));
    let confirmed = Signal::derive(move || {
        matches!(
            outcome.get(),
            Some(LocalConfirmationAttempt::Confirmed { .. })
        )
    });

    view! {
        <DialogBody>
            {move || {
                dialog_notice(i18n.get_locale(), status.get(), outcome.get())
                    .map(|(tone, text)| inline_notice(tone, text))
            }}
            <Show when=move || !confirmed.get()>
                <p class="text-xs text-fg-muted">
                    {move || t!(i18n, local_confirmation.no_auto_replay_note)}
                </p>
            </Show>
        </DialogBody>
        <DialogFooter>
            <Button
                id="local-confirmation-close"
                variant=ButtonVariant::Ghost
                size=ButtonSize::Medium
                disabled=in_flight
                on_activate=move |_| control.close()
            >
                {move || if confirmed.get() {
                    t_string!(i18n, common.close).to_owned()
                } else {
                    t_string!(i18n, common.cancel).to_owned()
                }}
            </Button>
            <Show when=move || !confirmed.get()>
                <Button
                    id="local-confirmation-submit"
                    variant=ButtonVariant::Primary
                    size=ButtonSize::Medium
                    disabled=trigger_disabled
                    loading=in_flight
                    on_activate=confirm
                >
                    {move || if in_flight.get() {
                        t_string!(i18n, local_confirmation.confirming).to_owned()
                    } else {
                        t_string!(i18n, local_confirmation.confirm_action).to_owned()
                    }}
                </Button>
            </Show>
        </DialogFooter>
    }
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::runtime_capabilities::{
        RuntimeCapabilityId, RuntimeCapabilityReasonCode,
    };

    use super::*;

    #[test]
    fn post_classifier_handles_all_four_contract_branches_and_rejects_malformed_200() {
        assert_eq!(
            classify_local_confirmation_post(
                200,
                r#"{"outcome":"confirmed","remainingSeconds":900}"#
            ),
            LocalConfirmationAttempt::Confirmed {
                remaining_seconds: 900
            }
        );
        assert_eq!(
            classify_local_confirmation_post(
                200,
                r#"{"outcome":"cancelled","remainingSeconds":0}"#
            ),
            LocalConfirmationAttempt::Cancelled {
                remaining_seconds: 0
            }
        );
        assert_eq!(
            classify_local_confirmation_post(
                200,
                r#"{"outcome":"cancelled","remainingSeconds":120}"#
            ),
            LocalConfirmationAttempt::Cancelled {
                remaining_seconds: 120
            }
        );
        // Confirmed with 0 remaining seconds violates the closed contract.
        assert_eq!(
            classify_local_confirmation_post(
                200,
                r#"{"outcome":"confirmed","remainingSeconds":0}"#
            ),
            LocalConfirmationAttempt::Failed
        );
        assert_eq!(
            classify_local_confirmation_post(200, "not-json"),
            LocalConfirmationAttempt::Failed
        );
        assert_eq!(
            classify_local_confirmation_post(409, r#"{"code":"request_conflict"}"#),
            LocalConfirmationAttempt::Conflict
        );
        assert_eq!(
            classify_local_confirmation_post(503, r#"{"code":"dependency_unavailable"}"#),
            LocalConfirmationAttempt::Unavailable
        );
        assert_eq!(
            classify_local_confirmation_post(500, ""),
            LocalConfirmationAttempt::Failed
        );
    }

    #[test]
    fn unavailable_state_after_timeout_never_disables_the_confirmation_trigger() {
        for status in [
            None,
            Some(LocalConfirmationStatus {
                state: LocalConfirmationState::Required,
                remaining_seconds: 0,
            }),
            Some(LocalConfirmationStatus {
                state: LocalConfirmationState::Pending,
                remaining_seconds: 0,
            }),
            Some(LocalConfirmationStatus {
                state: LocalConfirmationState::Unavailable,
                remaining_seconds: 0,
            }),
            Some(LocalConfirmationStatus {
                state: LocalConfirmationState::Fresh,
                remaining_seconds: 600,
            }),
        ] {
            assert!(
                can_trigger_confirmation(false, status),
                "trigger must remain enabled for {status:?}"
            );
            assert!(!can_trigger_confirmation(true, status));
        }
    }

    #[test]
    fn account_menu_trigger_appears_only_on_desktop_when_permission_required_or_unavailable() {
        let entry = |state, reason| {
            RuntimeCapabilityEntry::try_new(RuntimeCapabilityId::LocalConfirmation, state, reason)
                .unwrap()
        };
        let perm_required = entry(
            RuntimeCapabilityState::PermissionRequired,
            RuntimeCapabilityReasonCode::LocalConfirmationRequired,
        );
        let unavailable = entry(
            RuntimeCapabilityState::Unavailable,
            RuntimeCapabilityReasonCode::LocalConfirmationUnavailable,
        );
        let ready = entry(
            RuntimeCapabilityState::Ready,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        );
        let unsupported = entry(
            RuntimeCapabilityState::Unsupported,
            RuntimeCapabilityReasonCode::PlatformUnimplemented,
        );

        assert!(account_menu_shows_local_confirmation(
            true,
            Some(perm_required)
        ));
        assert!(account_menu_shows_local_confirmation(
            true,
            Some(unavailable)
        ));
        assert!(!account_menu_shows_local_confirmation(true, Some(ready)));
        assert!(!account_menu_shows_local_confirmation(
            true,
            Some(unsupported)
        ));
        assert!(!account_menu_shows_local_confirmation(true, None));
        assert!(!account_menu_shows_local_confirmation(
            false,
            Some(perm_required)
        ));
        assert!(!account_menu_shows_local_confirmation(
            false,
            Some(unavailable)
        ));
    }

    #[test]
    fn prompt_if_required_opens_dialog_only_on_desktop_but_always_clears_secrets() {
        Owner::new().with(|| {
            let desktop = LocalConfirmationControl::new();
            prompt_if_required_for_host(Some(desktop), ApiError::LocalConfirmationRequired, true);
            assert!(desktop.is_open().get_untracked());
            assert_eq!(desktop.clear_secrets_epoch.get_untracked(), 1);

            let web = LocalConfirmationControl::new();
            prompt_if_required_for_host(Some(web), ApiError::LocalConfirmationRequired, false);
            assert!(!web.is_open().get_untracked());
            assert_eq!(web.clear_secrets_epoch.get_untracked(), 1);

            let other = LocalConfirmationControl::new();
            prompt_if_required_for_host(Some(other), ApiError::Unauthorized, true);
            prompt_if_required_for_host(Some(other), ApiError::Conflict, false);
            assert!(!other.is_open().get_untracked());
            assert_eq!(other.clear_secrets_epoch.get_untracked(), 0);

            assert_eq!(desktop.confirmed_epoch().get_untracked(), 0);
            desktop.mark_confirmed();
            assert_eq!(desktop.confirmed_epoch().get_untracked(), 1);
            assert_eq!(desktop.clear_secrets_epoch.get_untracked(), 1);
        });
    }
}
