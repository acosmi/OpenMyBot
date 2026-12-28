//! First-party Wrok Bot brand mark and inline geometric wordmark.
use leptos::prelude::*;

/// Static white-ceramic squircle twin-bubble brand mark.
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

/// Inline geometric "wrok Bot" wordmark: `wrok` inherits `currentColor`, centered `#F0971D` amber dot, `#5FBDEB` sky-blue `Bot`.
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
                stroke-width="2.25"
                stroke-linecap="butt"
                stroke-linejoin="miter"
                stroke-miterlimit="2.5"
            >
                <path d="M1.6 16.5L9.4 34.8L16.4 17.8L23.6 34.8L31.4 16.5" />
                <path d="M37.4 16.5V35.8M37.4 23.6C37.4 18.8 40.9 16.6 46.2 16.8" />
                <circle cx="58.5" cy="25.9" r="9.6" />
                <path d="M74.1 1.1V35.9M88.2 16.5L74.1 27.9M78.2 24.6L89.0 35.9" />
            </g>
            <circle cx="58.5" cy="25.9" r="4.75" fill="#F0971D" />
            <g
                stroke="#5FBDEB"
                stroke-width="2.25"
                stroke-linecap="butt"
                stroke-linejoin="miter"
                stroke-miterlimit="2.5"
            >
                <path d="M104.2 8.9H116.0A6.45 6.45 0 0 1 116.0 21.8H104.2V8.9ZM104.2 21.8H117.2A6.75 6.75 0 0 1 117.2 35.3H104.2V21.8Z" />
                <circle cx="138.9" cy="25.9" r="9.6" />
                <path d="M152.3 17.3H165.4M157.5 10.1V30.0C157.5 34.6 160.8 36.2 166.5 34.4" />
            </g>
        </svg>
    }
}
