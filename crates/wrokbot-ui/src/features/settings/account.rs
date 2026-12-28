//! Read-only account projection for `/settings`:
//! - Server Web displays the authenticated identity from `GET /api/me` (`CurrentUser` + role).
//! - Desktop Local (`is_tauri_host()`) aligns with the Zone 2 Acosmi SDK Gateway primary account
//!   so users never see the internal single-user OS anchor (`Desktop Local User` /
//!   `desktop-local@localhost.invalid`) or stale "not connected yet" copy (`UI spec v5.3 V53-16`).

use crate::{
    api::load_current_user,
    features::layout::PageSection,
    i18n::{t, t_string, use_i18n},
    primitives::{Badge, BadgeTone, Button, ButtonSize, ButtonVariant, Notice, NoticeTone},
};
use leptos::prelude::*;
use openmybot_contracts::auth::Role;

#[cfg(any(target_arch = "wasm32", test))]
use crate::shell::app_sidebar::account::{
    gateway_connection_operable, primary_gateway_connection, split_profile_summary,
};
#[cfg(target_arch = "wasm32")]
use crate::{
    api::list_sdk_gateway_connections,
    runtime_capabilities::{
        RuntimeCapabilitiesDirectory, SourceSurfacePolicy, source_surface_policy,
    },
};
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::runtime_capabilities::RuntimeCapabilityId;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::sdk_gateway_login::SdkGatewayConnectionSummary;

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum DesktopAccountProjection {
    Connected {
        primary: String,
        secondary: Option<String>,
    },
    NeedsRelogin {
        primary: String,
        secondary: Option<String>,
    },
    SignedOut,
}

#[cfg(any(target_arch = "wasm32", test))]
fn project_desktop_account(
    connections: &[SdkGatewayConnectionSummary],
) -> DesktopAccountProjection {
    let Some(conn) = primary_gateway_connection(connections) else {
        return DesktopAccountProjection::SignedOut;
    };
    let (raw_primary, secondary_opt) = split_profile_summary(&conn.name);
    let primary = if raw_primary.is_empty() {
        "Acosmi".to_owned()
    } else {
        raw_primary.to_owned()
    };
    let secondary = secondary_opt.map(str::to_owned);
    if gateway_connection_operable(conn) {
        DesktopAccountProjection::Connected { primary, secondary }
    } else {
        DesktopAccountProjection::NeedsRelogin { primary, secondary }
    }
}

#[component]
pub(super) fn AccountSummary() -> impl IntoView {
    #[cfg(target_arch = "wasm32")]
    if crate::api::desktop_transport::is_tauri_host() {
        return view! { <DesktopAccountSummary /> }.into_any();
    }
    view! { <ServerAccountSummary /> }.into_any()
}

#[component]
fn ServerAccountSummary() -> impl IntoView {
    let i18n = use_i18n();
    let user = LocalResource::new(load_current_user);
    view! {
        <PageSection heading_id="settings-account-title" title=move || t_string!(i18n, account.title).to_owned()>
            <Suspense fallback=move || view! { <p class="ob-loading" role="status">{move || t!(i18n, account.loading)}</p> }>
                {move || user.get().map(|result| match result {
                    Ok(identity) => {
                        let name = identity.name.filter(|name| !name.trim().is_empty()).unwrap_or_else(|| identity.email.clone());
                        let administrator = identity.role == Role::Admin;
                        view! {
                            <div class="ob-settings-preference-list">
                                <div class="ob-settings-preference-row">
                                    <div class="ob-compact-row-main">
                                        <strong class="text-sm font-semibold text-fg truncate">{name}</strong>
                                        <span class="ob-compact-row-meta">{identity.email}</span>
                                    </div>
                                    <div class="ob-compact-row-actions">
                                        <Badge tone=BadgeTone::Neutral>
                                            {move || if administrator {
                                                t_string!(i18n, account.role_admin).to_owned()
                                            } else {
                                                t_string!(i18n, account.role_member).to_owned()
                                            }}
                                        </Badge>
                                    </div>
                                </div>
                            </div>
                        }.into_any()
                    }
                    Err(_) => view! {
                        <Notice tone=NoticeTone::Error>
                            <span>{move || t!(i18n, account.load_failed)}</span>
                            <Button variant=ButtonVariant::Ghost size=ButtonSize::Small on_activate=move |_| user.refetch()>{move || t!(i18n, common.retry)}</Button>
                        </Notice>
                    }.into_any()
                })}
            </Suspense>
            <div id="settings-account-usage" class="ob-readonly-capability-bar" role="status">
                <span>{move || t!(i18n, account.profile_source)}</span>
                <span>{move || t!(i18n, account.usage_pending)}</span>
                <span>{move || t!(i18n, account.cap_boundary)}</span>
            </div>
        </PageSection>
    }
}

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Debug, PartialEq, Eq)]
enum DesktopAccountState {
    Loading,
    Failed,
    Ready(DesktopAccountProjection),
}

#[cfg(target_arch = "wasm32")]
#[component]
fn DesktopAccountSummary() -> impl IntoView {
    let i18n = use_i18n();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let state = RwSignal::new(DesktopAccountState::Loading);
    let retry_tick = RwSignal::new(0_u64);
    let read_epoch = RwSignal::new(0_u64);

    Effect::new(move |_| {
        retry_tick.track();
        let policy = match caps {
            Some(dir) => {
                let _ = dir.v2_catalog_epoch.get();
                source_surface_policy(
                    dir.status.get(),
                    dir.entry(RuntimeCapabilityId::ModelSdkGateway),
                )
            }
            None => SourceSurfacePolicy::LoadFailed,
        };
        let epoch = read_epoch.get_untracked().saturating_add(1);
        read_epoch.set(epoch);
        match policy {
            SourceSurfacePolicy::Loading => {
                state.set(DesktopAccountState::Loading);
            }
            SourceSurfacePolicy::LoadFailed => {
                state.set(DesktopAccountState::Failed);
            }
            SourceSurfacePolicy::ReadOnlyBlocked(_) => {
                state.set(DesktopAccountState::Ready(
                    DesktopAccountProjection::SignedOut,
                ));
            }
            SourceSurfacePolicy::Interactive { .. } => {
                state.set(DesktopAccountState::Loading);
                leptos::task::spawn_local_scoped_with_cancellation(async move {
                    let result = list_sdk_gateway_connections().await;
                    if read_epoch.try_get_untracked() != Some(epoch) {
                        return;
                    }
                    match result {
                        Ok(list) => state.set(DesktopAccountState::Ready(project_desktop_account(
                            &list.connections,
                        ))),
                        Err(_) => state.set(DesktopAccountState::Failed),
                    }
                });
            }
        }
    });

    let retry = move |_| {
        if let Some(dir) = caps
            && matches!(
                source_surface_policy(
                    dir.status.get_untracked(),
                    dir.entry(RuntimeCapabilityId::ModelSdkGateway),
                ),
                SourceSurfacePolicy::LoadFailed
            )
        {
            dir.reload();
        }
        retry_tick.update(|tick| *tick = tick.saturating_add(1));
    };

    view! {
        <PageSection heading_id="settings-account-title" title=move || t_string!(i18n, account.title).to_owned()>
            {move || match state.get() {
                DesktopAccountState::Loading => view! {
                    <p class="ob-loading" role="status">{move || t!(i18n, account.loading)}</p>
                }.into_any(),
                DesktopAccountState::Failed => view! {
                    <Notice tone=NoticeTone::Error>
                        <span>{move || t!(i18n, account.load_failed)}</span>
                        <Button variant=ButtonVariant::Ghost size=ButtonSize::Small on_activate=retry>
                            {move || t!(i18n, common.retry)}
                        </Button>
                    </Notice>
                }.into_any(),
                DesktopAccountState::Ready(
                    projection @ (DesktopAccountProjection::Connected { .. }
                    | DesktopAccountProjection::NeedsRelogin { .. }),
                ) => {
                    let (primary, secondary, connected) = match projection {
                        DesktopAccountProjection::Connected { primary, secondary } => {
                            (primary, secondary, true)
                        }
                        DesktopAccountProjection::NeedsRelogin { primary, secondary } => {
                            (primary, secondary, false)
                        }
                        DesktopAccountProjection::SignedOut => unreachable!(),
                    };
                    let badge_tone = if connected {
                        BadgeTone::Success
                    } else {
                        BadgeTone::Caution
                    };
                    view! {
                        <div class="ob-settings-preference-list">
                            <div class="ob-settings-preference-row">
                                <div class="ob-compact-row-main">
                                    <strong class="text-sm font-semibold text-fg truncate">{primary}</strong>
                                    {secondary.map(|email| view! {
                                        <span class="ob-compact-row-meta">{email}</span>
                                    })}
                                </div>
                                <div class="ob-compact-row-actions">
                                    <Badge tone=badge_tone>
                                        {move || if connected {
                                            t_string!(i18n, shell.account_connected).to_owned()
                                        } else {
                                            t_string!(i18n, shell.account_relogin_needed).to_owned()
                                        }}
                                    </Badge>
                                    <a class="ob-button" data-variant="secondary" data-size="sm" href="/settings/models">
                                        {move || t!(i18n, models.title)}
                                    </a>
                                </div>
                            </div>
                        </div>
                    }.into_any()
                }
                DesktopAccountState::Ready(DesktopAccountProjection::SignedOut) => view! {
                    <div class="ob-settings-preference-list">
                        <div class="ob-settings-preference-row">
                            <div class="ob-compact-row-main">
                                <strong class="text-sm font-semibold text-fg truncate">
                                    {move || t!(i18n, account.desktop_signed_out_title)}
                                </strong>
                                <span class="ob-compact-row-meta">
                                    {move || t!(i18n, account.desktop_signed_out_help)}
                                </span>
                            </div>
                            <div class="ob-compact-row-actions">
                                <a class="ob-button" data-variant="primary" data-size="sm" href="/settings/models">
                                    {move || t!(i18n, shell.account_signin_acosmi)}
                                </a>
                            </div>
                        </div>
                    </div>
                }.into_any(),
            }}
            <div id="settings-account-usage" class="ob-readonly-capability-bar" role="status">
                <span>{move || t!(i18n, account.desktop_profile_source)}</span>
                <span>{move || t!(i18n, account.cap_boundary)}</span>
            </div>
        </PageSection>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::sdk_gateway_login::SdkGatewayConnectionState;

    fn connection(
        id: &str,
        name: &str,
        state: SdkGatewayConnectionState,
        enabled: bool,
        needs_login: bool,
    ) -> SdkGatewayConnectionSummary {
        SdkGatewayConnectionSummary {
            connection_id: id.to_owned(),
            name: name.to_owned(),
            state,
            enabled,
            needs_login,
            revision: 1,
        }
    }

    #[test]
    fn desktop_account_projection_maps_connected_needs_relogin_and_signed_out() {
        assert_eq!(
            project_desktop_account(&[]),
            DesktopAccountProjection::SignedOut
        );

        let connected = [connection(
            "conn-1",
            "测试112233 · fushihua@zfbgt.com",
            SdkGatewayConnectionState::Ready,
            true,
            false,
        )];
        assert_eq!(
            project_desktop_account(&connected),
            DesktopAccountProjection::Connected {
                primary: "测试112233".to_owned(),
                secondary: Some("fushihua@zfbgt.com".to_owned()),
            }
        );

        let single_name = [connection(
            "conn-2",
            "  Acosmi  ",
            SdkGatewayConnectionState::Ready,
            true,
            false,
        )];
        assert_eq!(
            project_desktop_account(&single_name),
            DesktopAccountProjection::Connected {
                primary: "Acosmi".to_owned(),
                secondary: None,
            }
        );

        let relogin = [connection(
            "conn-3",
            "测试112233 · fushihua@zfbgt.com",
            SdkGatewayConnectionState::AuthRequired,
            true,
            true,
        )];
        assert_eq!(
            project_desktop_account(&relogin),
            DesktopAccountProjection::NeedsRelogin {
                primary: "测试112233".to_owned(),
                secondary: Some("fushihua@zfbgt.com".to_owned()),
            }
        );

        // Prefers the operable Ready connection when multiple persisted connections exist.
        let mixed = [relogin[0].clone(), connected[0].clone()];
        assert_eq!(
            project_desktop_account(&mixed),
            DesktopAccountProjection::Connected {
                primary: "测试112233".to_owned(),
                secondary: Some("fushihua@zfbgt.com".to_owned()),
            }
        );

        // Blank connection name falls back safely without rendering an empty heading.
        let blank = [connection(
            "conn-4",
            "   ",
            SdkGatewayConnectionState::Ready,
            true,
            false,
        )];
        assert_eq!(
            project_desktop_account(&blank),
            DesktopAccountProjection::Connected {
                primary: "Acosmi".to_owned(),
                secondary: None,
            }
        );
    }
}
