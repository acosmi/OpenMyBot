//! Deterministic, bounded ASCII DOM ID and listbox value tokens.
//!
//! Shared UI primitives (`primitives::listbox`, `primitives::menu`) strictly enforce bounded
//! ASCII DOM `id` (`<= 128` bytes of `[A-Za-z0-9_-]`) and option `value` (`<= 256` control-free
//! bytes). Server-owned identifiers (`sdk_gateway:<uuid>:<model>`, `account_bridge:<uuid>:<model>`,
//! arbitrary `BotId` or `ThreadId`) may exceed those bounds or contain characters outside the DOM
//! token grammar. Callers derive fixed-length SHA-256 tokens with domain separation and explicit
//! byte-length framing, then map chosen tokens back to raw DTO values via the current candidate
//! table.

use core::fmt::Write as _;

use sha2::{Digest, Sha256};

/// Maximum prefix length so `<prefix>-<64 hex>` stays `<= 119` bytes, leaving headroom for
/// primitive suffixes such as `-trigger` and `-content` within the 128-byte DOM `id` ceiling.
const MAX_PREFIX_LEN: usize = 54;

/// Build a deterministic, bounded ASCII DOM token `<prefix>-<64 lowercase hex>` using SHA-256
/// over a domain-separated, byte-length-framed tuple.
///
/// - `prefix` must be a non-empty ASCII `[A-Za-z0-9_-]` token of length `<= 54`.
/// - `domain` separates unrelated namespaces so tokens from different domains never collide.
/// - Every slice in `parts` is prefixed with its big-endian `u64` byte length before hashing, so
///   delimiter characters inside values cannot create cross-field ambiguity.
#[must_use]
pub(crate) fn bounded_dom_token(prefix: &str, domain: &str, parts: &[&str]) -> String {
    assert!(
        !prefix.is_empty()
            && prefix.len() <= MAX_PREFIX_LEN
            && prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "bounded_dom_token prefix must be a short ASCII DOM token"
    );

    let mut hasher = Sha256::new();
    update_framed(&mut hasher, domain.as_bytes());
    hasher.update((parts.len() as u64).to_be_bytes());
    for part in parts {
        update_framed(&mut hasher, part.as_bytes());
    }
    let digest = hasher.finalize();

    let mut out = String::with_capacity(prefix.len() + 1 + 64);
    out.push_str(prefix);
    out.push('-');
    for byte in digest {
        write!(&mut out, "{byte:02x}").expect("writing to String cannot fail");
    }
    out
}

fn update_framed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn assert_valid_dom_id(id: &str) {
        assert!(
            !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "invalid DOM id ({} bytes): {id}",
            id.len()
        );
    }

    pub(crate) fn assert_valid_listbox_value(value: &str) {
        assert!(
            !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control),
            "invalid listbox value ({} bytes): {value:?}",
            value.len()
        );
    }

    #[test]
    fn bounded_dom_token_is_deterministic_domain_separated_and_length_framed() {
        let a = bounded_dom_token("item", "domain.one", &["a|b", "c"]);
        let b = bounded_dom_token("item", "domain.one", &["a", "b|c"]);
        let c = bounded_dom_token("item", "domain.two", &["a|b", "c"]);
        let d = bounded_dom_token("item", "domain.one", &["a|b", "c"]);

        assert_eq!(a, d);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), "item-".len() + 64);
        assert_valid_dom_id(&a);
        assert_valid_listbox_value(&a);
    }

    #[test]
    fn bounded_dom_token_handles_extreme_lengths_unicode_and_control_bytes() {
        let huge = format!("sdk_gateway:{}:{}", "x".repeat(512), "中文/\n\t?=& ");
        let token = bounded_dom_token("run-model-v2", "domain.huge", &[&huge]);
        assert_valid_dom_id(&token);
        assert_valid_dom_id(&format!("{token}-trigger"));
        assert_valid_dom_id(&format!("{token}-content"));
        assert_valid_listbox_value(&token);
    }
}
