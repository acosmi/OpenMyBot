//! First-party Wrok Bot brand mark and inline geometric wordmark.
use leptos::prelude::*;

/// Static transparent 3D glass sphere brand mark.
#[component]
pub(crate) fn BrandMark(#[prop(optional)] sign_in: bool) -> impl IntoView {
    if sign_in {
        view! {
            <img
                class="ob-sign-logo"
                src="/brand/wrok-bot-logo.png"
                alt=""
                width="56"
                height="56"
                decoding="async"
            />
        }
        .into_any()
    } else {
        view! {
            <img
                class="ob-brand-mark"
                src="/brand/wrok-bot-logo.png"
                alt=""
                width="48"
                height="48"
                decoding="async"
            />
        }
        .into_any()
    }
}

/// Inline geometric "wrok Bot" wordmark inheriting `currentColor` with its amber dot accent.
#[component]
pub(crate) fn BrandWordmark(#[prop(optional)] sign_in: bool) -> impl IntoView {
    view! {
        <svg
            class="ob-brand-wordmark"
            data-size=if sign_in { "sign" } else { "nav" }
            viewBox="0 0 168 38"
            fill="none"
            aria-hidden="true"
            focusable="false"
        >
            <g
                stroke="currentColor"
                stroke-width="2.2"
                stroke-linecap="butt"
                stroke-linejoin="miter"
                stroke-miterlimit="2.5"
            >
                <path d="M2.2 16.4L9.8 34.4L17 17.6L24.2 34.4L31.8 16.4" />
                <path d="M37.8 16.4V35.6M37.8 23.6C37.8 19 41.2 16.8 46.8 17" />
                <circle cx="58.9" cy="25.8" r="9.6" />
                <path d="M74.2 1.2V35.6M87.8 16.4L74.2 27.6M78.2 24.4L88.6 35.6" />
                <path d="M104.1 9.0H115.8A6.5 6.5 0 0 1 115.8 22.0H104.1V9.0ZM104.1 22.0H117.0A6.5 6.5 0 0 1 117.0 35.0H104.1V22.0Z" />
                <circle cx="138.5" cy="25.8" r="9.6" />
                <path d="M151.8 17.1H165.0M157.0 10.2V29.8C157.0 34.4 160.2 36.0 166.0 34.2" />
            </g>
            <circle cx="61.2" cy="22.2" r="2.55" fill="#E59A1A" />
        </svg>
    }
}
