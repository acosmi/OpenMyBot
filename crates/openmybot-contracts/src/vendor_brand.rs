//! Closed model vendor brand identifiers shared across native and WASM layers.

use serde::{Deserialize, Serialize};

/// Explicit vendor brand identifier for UI logo rendering (presentation only; never authority).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModelVendorBrand {
    /// Google (Gemini / Gemma / Vertex).
    #[serde(rename = "google")]
    Google,
    /// Anthropic (Claude).
    #[serde(rename = "anthropic")]
    Anthropic,
    /// OpenAI (GPT / o-series / Codex).
    #[serde(rename = "openai")]
    OpenAi,
    /// DeepSeek.
    #[serde(rename = "deepseek")]
    DeepSeek,
    /// Alibaba Qwen / DashScope / Tongyi.
    #[serde(rename = "qwen")]
    Qwen,
    /// Meta (Llama).
    #[serde(rename = "meta")]
    Meta,
    /// Mistral AI.
    #[serde(rename = "mistral")]
    Mistral,
    /// xAI (Grok).
    #[serde(rename = "xai")]
    Xai,
    /// Moonshot AI (Kimi).
    #[serde(rename = "moonshot")]
    Moonshot,
    /// Zhipu AI (GLM / Z.AI).
    #[serde(rename = "zhipu")]
    Zhipu,
    /// Generic fallback brand mark.
    #[serde(rename = "generic")]
    Generic,
}

impl ModelVendorBrand {
    /// Stable lowercase wire and storage spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::DeepSeek => "deepseek",
            Self::Qwen => "qwen",
            Self::Meta => "meta",
            Self::Mistral => "mistral",
            Self::Xai => "xai",
            Self::Moonshot => "moonshot",
            Self::Zhipu => "zhipu",
            Self::Generic => "generic",
        }
    }

    /// Parse an exact lowercase wire or storage spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "google" => Some(Self::Google),
            "anthropic" => Some(Self::Anthropic),
            "openai" => Some(Self::OpenAi),
            "deepseek" => Some(Self::DeepSeek),
            "qwen" => Some(Self::Qwen),
            "meta" => Some(Self::Meta),
            "mistral" => Some(Self::Mistral),
            "xai" => Some(Self::Xai),
            "moonshot" => Some(Self::Moonshot),
            "zhipu" => Some(Self::Zhipu),
            "generic" => Some(Self::Generic),
            _ => None,
        }
    }

    /// Deterministically project an upstream provider literal into a closed vendor brand.
    #[must_use]
    pub fn from_provider_hint(provider: &str) -> Option<Self> {
        match provider.trim().to_ascii_lowercase().as_str() {
            "google" | "vertex" | "gemini" => Some(Self::Google),
            "anthropic" | "claude" => Some(Self::Anthropic),
            "openai" | "codex" => Some(Self::OpenAi),
            "deepseek" => Some(Self::DeepSeek),
            "qwen" | "dashscope" | "alibaba" | "tongyi" => Some(Self::Qwen),
            "meta" => Some(Self::Meta),
            "mistral" => Some(Self::Mistral),
            "xai" | "grok" => Some(Self::Xai),
            "moonshot" | "kimi" => Some(Self::Moonshot),
            "zhipu" | "zai" | "z.ai" | "bigmodel" => Some(Self::Zhipu),
            "generic" => Some(Self::Generic),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_serde_renames_emit_exact_lowercase_wire_values() {
        let cases = [
            (ModelVendorBrand::Google, "google"),
            (ModelVendorBrand::Anthropic, "anthropic"),
            (ModelVendorBrand::OpenAi, "openai"),
            (ModelVendorBrand::DeepSeek, "deepseek"),
            (ModelVendorBrand::Qwen, "qwen"),
            (ModelVendorBrand::Meta, "meta"),
            (ModelVendorBrand::Mistral, "mistral"),
            (ModelVendorBrand::Xai, "xai"),
            (ModelVendorBrand::Moonshot, "moonshot"),
            (ModelVendorBrand::Zhipu, "zhipu"),
            (ModelVendorBrand::Generic, "generic"),
        ];
        for (variant, literal) in cases {
            assert_eq!(variant.as_str(), literal);
            assert_eq!(ModelVendorBrand::parse(literal), Some(variant));
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(json, format!("\"{literal}\""));
            let back: ModelVendorBrand = serde_json::from_str(&json).unwrap();
            assert_eq!(back, variant);
        }
        assert_eq!(ModelVendorBrand::parse("openAi"), None);
        assert_eq!(ModelVendorBrand::parse("deepSeek"), None);
        assert_eq!(ModelVendorBrand::parse("unknown"), None);
    }

    #[test]
    fn provider_hints_map_known_aliases_and_reject_unknowns() {
        assert_eq!(
            ModelVendorBrand::from_provider_hint("  Vertex "),
            Some(ModelVendorBrand::Google)
        );
        assert_eq!(
            ModelVendorBrand::from_provider_hint("DashScope"),
            Some(ModelVendorBrand::Qwen)
        );
        assert_eq!(
            ModelVendorBrand::from_provider_hint("Z.AI"),
            Some(ModelVendorBrand::Zhipu)
        );
        assert_eq!(
            ModelVendorBrand::from_provider_hint("zai"),
            Some(ModelVendorBrand::Zhipu)
        );
        assert_eq!(
            ModelVendorBrand::from_provider_hint("codex"),
            Some(ModelVendorBrand::OpenAi)
        );
        assert_eq!(ModelVendorBrand::from_provider_hint("metadata"), None);
        assert_eq!(ModelVendorBrand::from_provider_hint(""), None);
    }
}
