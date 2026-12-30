//! Colorful official vendor brand SVG marks for Model Picker (`D7`) and Model Services (`D3`).
//! Uses pure inline SVG fills (zero Tailwind arbitrary color classes, 100% `design-lint` compliant).

use leptos::prelude::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ModelVendor {
    Google,
    Anthropic,
    OpenAi,
    DeepSeek,
    Qwen,
    Meta,
    Mistral,
    Xai,
    Moonshot,
    Zhipu,
    Generic,
}

/// Infer vendor logo from model identifier or display name (pure presentation only; never authority).
#[must_use]
pub(crate) fn detect_vendor(model: &str, name: &str) -> ModelVendor {
    let hay = format!("{} {}", model.to_ascii_lowercase(), name.to_ascii_lowercase());
    if hay.contains("gemini") || hay.contains("google") || hay.contains("gemma") {
        ModelVendor::Google
    } else if hay.contains("claude") || hay.contains("anthropic") {
        ModelVendor::Anthropic
    } else if hay.contains("gpt")
        || hay.contains("openai")
        || hay.contains("o1-")
        || hay.contains("o3-")
        || hay.contains("o4-")
        || hay.starts_with("o1")
        || hay.starts_with("o3")
        || hay.starts_with("o4")
    {
        ModelVendor::OpenAi
    } else if hay.contains("deepseek") {
        ModelVendor::DeepSeek
    } else if hay.contains("qwen") || hay.contains("tongyi") || hay.contains("qwq") {
        ModelVendor::Qwen
    } else if hay.contains("llama") || hay.contains("meta") {
        ModelVendor::Meta
    } else if hay.contains("mistral") || hay.contains("mixtral") || hay.contains("codestral") {
        ModelVendor::Mistral
    } else if hay.contains("grok") || hay.contains("xai") {
        ModelVendor::Xai
    } else if hay.contains("kimi") || hay.contains("moonshot") {
        ModelVendor::Moonshot
    } else if hay.contains("glm") || hay.contains("zhipu") || hay.contains("chatglm") {
        ModelVendor::Zhipu
    } else {
        ModelVendor::Generic
    }
}

/// Crisp 16x16 colorful brand SVG mark.
#[component]
pub(crate) fn VendorBrandLogo(model: String, name: String) -> impl IntoView {
    let vendor = detect_vendor(&model, &name);
    match vendor {
        ModelVendor::Google => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M8 1.5C8.5 5.2 10.8 7.5 14.5 8C10.8 8.5 8.5 10.8 8 14.5C7.5 10.8 5.2 8.5 1.5 8C5.2 7.5 7.5 5.2 8 1.5Z" fill="#4285F4"/>
                <path d="M8 1.5C8.5 5.2 10.8 7.5 14.5 8H8V1.5Z" fill="#EA4335"/>
                <path d="M8 8H14.5C10.8 8.5 8.5 10.8 8 14.5V8Z" fill="#34A853"/>
                <path d="M1.5 8H8V14.5C7.5 10.8 5.2 8.5 1.5 8Z" fill="#FBBC05"/>
            </svg>
        }
        .into_any(),
        ModelVendor::Anthropic => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M8 1.5v13M1.5 8h13M3.4 3.4l9.2 9.2M12.6 3.4l-9.2 9.2" stroke="#D97757" stroke-width="1.8" stroke-linecap="round"/>
                <circle cx="8" cy="8" r="2.1" fill="#D97757"/>
            </svg>
        }
        .into_any(),
        ModelVendor::OpenAi => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <circle cx="8" cy="8" r="5.6" stroke="#10A37F" stroke-width="1.6"/>
                <path d="M8 2.6v5.4l4.5 2.6M8 8L3.5 10.6M5.2 4.3l5.6 3.2" stroke="#10A37F" stroke-width="1.35" stroke-linecap="round"/>
            </svg>
        }
        .into_any(),
        ModelVendor::DeepSeek => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M2.2 9.2C3 5.3 6.2 3 9.7 3.5c2.2.3 3.7 1.8 4.1 3.9-.9-.6-2-.6-2.9-.1-.9.5-1.5 1.4-2.5 1.8-1.6.7-2.6-.1-3.5.7-.9.8-.6 2.1.6 2.6 1.7.7 4.2.5 6-.9-.9 1.7-3 2.7-5.4 2.3-2.5-.4-4.3-2.2-3.9-4.6Z" fill="#4D6BFE"/>
            </svg>
        }
        .into_any(),
        ModelVendor::Qwen => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <polygon points="8,1.6 13.8,5 13.8,11 8,14.4 2.2,11 2.2,5" stroke="#615CED" stroke-width="1.6" fill="#615CED" fill-opacity="0.16"/>
                <circle cx="8" cy="8" r="2.2" fill="#615CED"/>
            </svg>
        }
        .into_any(),
        ModelVendor::Meta => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M2.4 9.5c0-2.1 1.4-4 2.9-4 1.4 0 2.3 1.4 2.7 2.4.4-1 1.3-2.4 2.7-2.4 1.5 0 2.9 1.9 2.9 4 0 1.4-.9 2.5-2.1 2.5-1.2 0-2.2-1.1-3.5-3.2-1.3 2.1-2.3 3.2-3.5 3.2-1.2 0-2.1-1.1-2.1-2.5Z" stroke="#0668E1" stroke-width="1.6" stroke-linejoin="round"/>
            </svg>
        }
        .into_any(),
        ModelVendor::Mistral => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <rect x="2" y="3" width="3" height="2.4" fill="#F7D046"/>
                <rect x="11" y="3" width="3" height="2.4" fill="#F7D046"/>
                <rect x="2" y="6.8" width="5.2" height="2.4" fill="#F28F3B"/>
                <rect x="8.8" y="6.8" width="5.2" height="2.4" fill="#F28F3B"/>
                <rect x="2" y="10.6" width="3" height="2.4" fill="#E14628"/>
                <rect x="6.5" y="10.6" width="3" height="2.4" fill="#E14628"/>
                <rect x="11" y="10.6" width="3" height="2.4" fill="#E14628"/>
            </svg>
        }
        .into_any(),
        ModelVendor::Xai => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M3 13L13 3M3.5 4l3.5 4.2M9 7.8L12.5 12" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
            </svg>
        }
        .into_any(),
        ModelVendor::Moonshot => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M11.6 10.9A5.2 5.2 0 0 1 5.1 4.4a5.4 5.4 0 1 0 6.5 6.5Z" fill="#2563EB"/>
            </svg>
        }
        .into_any(),
        ModelVendor::Zhipu => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M8 1.8L14.2 8L8 14.2L1.8 8L8 1.8Z" fill="#3B82F6" fill-opacity="0.2" stroke="#3B82F6" stroke-width="1.6"/>
                <circle cx="8" cy="8" r="1.8" fill="#3B82F6"/>
            </svg>
        }
        .into_any(),
        ModelVendor::Generic => view! {
            <svg class="ob-vendor-logo" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <rect x="2.5" y="2.5" width="11" height="11" rx="3" fill="#6366F1" fill-opacity="0.18" stroke="#6366F1" stroke-width="1.5"/>
                <circle cx="8" cy="8" r="2.2" fill="#6366F1"/>
            </svg>
        }
        .into_any(),
    }
}
