//! Read-only account projection shared with the existing authenticated Server/Desktop host.
use crate::{
    api::load_current_user,
    features::layout::PageSection,
    i18n::{t, t_string, use_i18n},
    primitives::{Badge, BadgeTone, Button, ButtonSize, ButtonVariant, Notice, NoticeTone},
};
use leptos::prelude::*;
use openmybot_contracts::auth::Role;

#[component]
pub(super) fn AccountSummary() -> impl IntoView {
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
