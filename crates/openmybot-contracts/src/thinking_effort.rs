//! Closed six-level thinking effort contract shared across native and WASM layers.

use serde::{Deserialize, Serialize};

/// Maximum entries allowed in a model's declared `supported_thinking_efforts` list.
pub const MAX_SUPPORTED_THINKING_EFFORTS: usize = 6;

/// Closed six-level reasoning/thinking effort vocabulary covering all managed and custom adapters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThinkingEffort {
    /// Explicitly disable extended reasoning (`"off"`).
    Off,
    /// Low reasoning effort (`"low"`).
    Low,
    /// Medium reasoning effort (`"medium"`).
    Medium,
    /// High reasoning effort (`"high"`).
    High,
    /// Extra-high reasoning effort (`"xhigh"`).
    Xhigh,
    /// Maximum reasoning effort (`"max"`).
    Max,
}

/// Canonical ordered list of all closed thinking effort values.
pub const ALL_THINKING_EFFORTS: [ThinkingEffort; MAX_SUPPORTED_THINKING_EFFORTS] = [
    ThinkingEffort::Off,
    ThinkingEffort::Low,
    ThinkingEffort::Medium,
    ThinkingEffort::High,
    ThinkingEffort::Xhigh,
    ThinkingEffort::Max,
];

impl ThinkingEffort {
    /// Stable lowercase wire and storage spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }

    /// Parse an exact lowercase wire or storage spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "xhigh" => Some(Self::Xhigh),
            "max" => Some(Self::Max),
            _ => None,
        }
    }

    /// Verify a declared supported list has at most 6 entries and no duplicates, preserving order.
    #[must_use]
    pub fn is_valid_supported_list(efforts: &[Self]) -> bool {
        if efforts.len() > MAX_SUPPORTED_THINKING_EFFORTS {
            return false;
        }
        for (idx, item) in efforts.iter().enumerate() {
            if efforts[..idx].contains(item) {
                return false;
            }
        }
        true
    }

    /// Verify consistency between optional declared supported list and optional default effort.
    #[must_use]
    pub fn is_valid_effort_config(supported: Option<&[Self]>, default: Option<Self>) -> bool {
        let Some(list) = supported else {
            return true;
        };
        Self::is_valid_supported_list(list) && default.is_none_or(|d| list.contains(&d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_and_parse_cover_exact_closed_six_levels() {
        let expected = [
            (ThinkingEffort::Off, "off"),
            (ThinkingEffort::Low, "low"),
            (ThinkingEffort::Medium, "medium"),
            (ThinkingEffort::High, "high"),
            (ThinkingEffort::Xhigh, "xhigh"),
            (ThinkingEffort::Max, "max"),
        ];
        for (variant, literal) in expected {
            assert_eq!(variant.as_str(), literal);
            assert_eq!(ThinkingEffort::parse(literal), Some(variant));
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(json, format!("\"{literal}\""));
            let back: ThinkingEffort = serde_json::from_str(&json).unwrap();
            assert_eq!(back, variant);
        }
        for bad in ["", "OFF", "High", "ultra", "none", "minimal"] {
            assert_eq!(ThinkingEffort::parse(bad), None);
            assert!(serde_json::from_str::<ThinkingEffort>(&format!("\"{bad}\"")).is_err());
        }
    }

    #[test]
    fn supported_list_and_default_consistency_rules() {
        assert!(ThinkingEffort::is_valid_supported_list(&[]));
        assert!(ThinkingEffort::is_valid_supported_list(
            &ALL_THINKING_EFFORTS
        ));
        assert!(ThinkingEffort::is_valid_supported_list(&[
            ThinkingEffort::High,
            ThinkingEffort::Low,
        ]));
        assert!(!ThinkingEffort::is_valid_supported_list(&[
            ThinkingEffort::High,
            ThinkingEffort::High,
        ]));
        assert!(!ThinkingEffort::is_valid_supported_list(&[
            ThinkingEffort::Off,
            ThinkingEffort::Low,
            ThinkingEffort::Medium,
            ThinkingEffort::High,
            ThinkingEffort::Xhigh,
            ThinkingEffort::Max,
            ThinkingEffort::Off,
        ]));
        assert!(!ThinkingEffort::is_valid_effort_config(
            Some(&[]),
            Some(ThinkingEffort::High)
        ));
        assert!(ThinkingEffort::is_valid_effort_config(Some(&[]), None));
        assert!(ThinkingEffort::is_valid_effort_config(
            None,
            Some(ThinkingEffort::High)
        ));
        assert!(ThinkingEffort::is_valid_effort_config(
            Some(&[ThinkingEffort::Low, ThinkingEffort::High]),
            Some(ThinkingEffort::High)
        ));
        assert!(!ThinkingEffort::is_valid_effort_config(
            Some(&[ThinkingEffort::Low, ThinkingEffort::High]),
            Some(ThinkingEffort::Max)
        ));
    }
}
