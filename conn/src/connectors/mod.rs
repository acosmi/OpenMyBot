pub(crate) mod aliyun;
pub(crate) mod feishu;
pub(crate) mod fetch;
pub(crate) mod notion;

#[cfg(test)]
mod aliyun_tests;
#[cfg(test)]
mod connector_tests;

use crate::mail::RESULT_CHARS;
use crate::net::OutboundError;

const HEADER_CHAR_BUDGET: usize = 4_000;

#[derive(Clone, Debug, thiserror::Error)]
pub(crate) enum ConnectorError {
    #[error("invalid_arguments")]
    Invalid,
    #[error("unsupported_media_type")]
    UnsupportedMediaType,
    #[error("connector_auth_failed")]
    AuthFailed,
    #[error("document_not_shared_or_forbidden")]
    DocumentNotSharedOrForbidden,
    #[error("page_not_shared_or_not_found")]
    PageNotSharedOrNotFound,
    #[error("region_not_allowed")]
    RegionNotAllowed,
    #[error("namespace_not_allowed")]
    NamespaceNotAllowed,
    #[error("aliyun_forbidden")]
    AliyunForbidden,
    #[error("resource_not_found")]
    NotFound,
    #[error("upstream_forbidden")]
    Forbidden,
    #[error("upstream_http_error")]
    UpstreamHttp,
    #[error(transparent)]
    Outbound(#[from] OutboundError),
}

fn clean_header_value(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect()
}

pub(crate) fn project_untrusted_text(banner: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = String::new();
    let push_bounded = |buf: &mut String, line: &str| {
        let current = buf.chars().count();
        if current >= HEADER_CHAR_BUDGET {
            return;
        }
        let remaining = HEADER_CHAR_BUDGET - current;
        if line.chars().count() <= remaining {
            buf.push_str(line);
        } else {
            buf.extend(line.chars().take(remaining));
        }
    };

    push_bounded(&mut out, &format!("{banner}\n"));
    for (key, value) in headers {
        if value.is_empty() {
            continue;
        }
        push_bounded(
            &mut out,
            &format!("{key}: {}\n", clean_header_value(value, 512)),
        );
    }
    out.push('\n');

    let room = RESULT_CHARS.saturating_sub(out.chars().count());
    let cleaned = || {
        body.chars()
            .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
    };
    if cleaned().take(room + 1).count() <= room {
        out.extend(cleaned());
    } else {
        let marker = "\n\n[truncated]";
        let take_chars = room.saturating_sub(marker.chars().count());
        out.extend(cleaned().take(take_chars));
        out.push_str(marker);
    }
    out
}
