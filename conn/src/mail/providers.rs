use anyhow::{Result, anyhow};
use async_imap::types::NameAttribute;

use crate::config::{AccountProfile, EndpointConfig, ProviderKind, TlsMode};

use super::{Folder, FolderRole};

#[derive(Clone, Debug)]
pub(crate) struct ResolvedMailEndpoints {
    pub imap: EndpointConfig,
    pub smtp: EndpointConfig,
    pub requires_imap_id: bool,
    pub smtp_auto_saves_to_sent: bool,
    pub drafts_hints: &'static [&'static str],
    pub sent_hints: &'static [&'static str],
    pub drafts_override: Option<String>,
    pub sent_override: Option<String>,
}

struct ProviderTemplate {
    imap_host: &'static str,
    imap_port: u16,
    smtp_host: &'static str,
    smtp_port: u16,
    requires_imap_id: bool,
    smtp_auto_saves_to_sent: bool,
    drafts_hints: &'static [&'static str],
    sent_hints: &'static [&'static str],
}

const DOMESTIC_DRAFTS: &[&str] = &["Drafts", "草稿箱"];
const DOMESTIC_SENT: &[&str] = &["Sent Messages", "Sent Items", "Sent", "已发送"];
const NETEASE_DRAFTS: &[&str] = &["草稿箱", "Drafts"];
const NETEASE_SENT: &[&str] = &["已发送", "Sent Messages", "Sent"];
const GMAIL_DRAFTS: &[&str] = &["[Gmail]/Drafts", "Drafts"];
const GMAIL_SENT: &[&str] = &["[Gmail]/Sent Mail", "Sent"];

fn template_for(provider: ProviderKind) -> Option<ProviderTemplate> {
    match provider {
        ProviderKind::Synthetic
        | ProviderKind::Custom
        | ProviderKind::GmailApi
        | ProviderKind::MicrosoftGraph => None,
        ProviderKind::AliyunQiye => Some(ProviderTemplate {
            imap_host: "imap.qiye.aliyun.com",
            imap_port: 993,
            smtp_host: "smtp.qiye.aliyun.com",
            smtp_port: 465,
            requires_imap_id: false,
            smtp_auto_saves_to_sent: true,
            drafts_hints: DOMESTIC_DRAFTS,
            sent_hints: DOMESTIC_SENT,
        }),
        ProviderKind::TencentExmail => Some(ProviderTemplate {
            imap_host: "imap.exmail.qq.com",
            imap_port: 993,
            smtp_host: "smtp.exmail.qq.com",
            smtp_port: 465,
            requires_imap_id: false,
            smtp_auto_saves_to_sent: true,
            drafts_hints: DOMESTIC_DRAFTS,
            sent_hints: DOMESTIC_SENT,
        }),
        ProviderKind::Netease163 => Some(ProviderTemplate {
            imap_host: "imap.163.com",
            imap_port: 993,
            smtp_host: "smtp.163.com",
            smtp_port: 465,
            requires_imap_id: true,
            smtp_auto_saves_to_sent: true,
            drafts_hints: NETEASE_DRAFTS,
            sent_hints: NETEASE_SENT,
        }),
        ProviderKind::Netease126 => Some(ProviderTemplate {
            imap_host: "imap.126.com",
            imap_port: 993,
            smtp_host: "smtp.126.com",
            smtp_port: 465,
            requires_imap_id: true,
            smtp_auto_saves_to_sent: true,
            drafts_hints: NETEASE_DRAFTS,
            sent_hints: NETEASE_SENT,
        }),
        ProviderKind::NeteaseYeah => Some(ProviderTemplate {
            imap_host: "imap.yeah.net",
            imap_port: 993,
            smtp_host: "smtp.yeah.net",
            smtp_port: 465,
            requires_imap_id: true,
            smtp_auto_saves_to_sent: true,
            drafts_hints: NETEASE_DRAFTS,
            sent_hints: NETEASE_SENT,
        }),
        ProviderKind::NeteaseQiye => Some(ProviderTemplate {
            imap_host: "imap.qiye.163.com",
            imap_port: 993,
            smtp_host: "smtp.qiye.163.com",
            smtp_port: 465,
            requires_imap_id: true,
            smtp_auto_saves_to_sent: true,
            drafts_hints: NETEASE_DRAFTS,
            sent_hints: NETEASE_SENT,
        }),
        ProviderKind::Qq => Some(ProviderTemplate {
            imap_host: "imap.qq.com",
            imap_port: 993,
            smtp_host: "smtp.qq.com",
            smtp_port: 465,
            requires_imap_id: false,
            smtp_auto_saves_to_sent: true,
            drafts_hints: DOMESTIC_DRAFTS,
            sent_hints: DOMESTIC_SENT,
        }),
        ProviderKind::GmailAppPassword => Some(ProviderTemplate {
            imap_host: "imap.gmail.com",
            imap_port: 993,
            smtp_host: "smtp.gmail.com",
            smtp_port: 465,
            requires_imap_id: false,
            smtp_auto_saves_to_sent: true,
            drafts_hints: GMAIL_DRAFTS,
            sent_hints: GMAIL_SENT,
        }),
    }
}

pub(crate) fn resolve_endpoints(profile: &AccountProfile) -> Result<ResolvedMailEndpoints> {
    if matches!(
        profile.provider,
        ProviderKind::Synthetic | ProviderKind::GmailApi | ProviderKind::MicrosoftGraph
    ) {
        return Err(anyhow!(
            "account {} ({:?}) does not use IMAP/SMTP endpoints",
            profile.account_id,
            profile.provider
        ));
    }
    if let Some(tpl) = template_for(profile.provider) {
        let imap = profile.imap.clone().unwrap_or(EndpointConfig {
            host: tpl.imap_host.to_owned(),
            port: tpl.imap_port,
            tls: TlsMode::ImplicitTls,
        });
        let smtp = profile.smtp.clone().unwrap_or(EndpointConfig {
            host: tpl.smtp_host.to_owned(),
            port: tpl.smtp_port,
            tls: TlsMode::ImplicitTls,
        });
        Ok(ResolvedMailEndpoints {
            imap,
            smtp,
            requires_imap_id: profile.send_imap_id.unwrap_or(tpl.requires_imap_id),
            smtp_auto_saves_to_sent: profile
                .smtp_auto_saves_to_sent
                .unwrap_or(tpl.smtp_auto_saves_to_sent),
            drafts_hints: tpl.drafts_hints,
            sent_hints: tpl.sent_hints,
            drafts_override: profile.drafts_folder.clone(),
            sent_override: profile.sent_folder.clone(),
        })
    } else {
        let imap = profile
            .imap
            .clone()
            .ok_or_else(|| anyhow!("custom account {} missing imap config", profile.account_id))?;
        let smtp = profile
            .smtp
            .clone()
            .ok_or_else(|| anyhow!("custom account {} missing smtp config", profile.account_id))?;
        Ok(ResolvedMailEndpoints {
            imap,
            smtp,
            requires_imap_id: profile.send_imap_id.unwrap_or(false),
            smtp_auto_saves_to_sent: profile.smtp_auto_saves_to_sent.unwrap_or(false),
            drafts_hints: DOMESTIC_DRAFTS,
            sent_hints: DOMESTIC_SENT,
            drafts_override: profile.drafts_folder.clone(),
            sent_override: profile.sent_folder.clone(),
        })
    }
}

/// RFC 3501 §5.1.3 Modified Base64 alphabet (`/` replaced by `,`, no `=` padding).
const MUTF7_ENCODE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

fn mutf7_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b',' => Some(63),
        _ => None,
    }
}

pub(crate) fn encode_mutf7(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pending_utf16: Vec<u16> = Vec::new();

    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        out.push('&');
        let mut bytes = Vec::with_capacity(pending.len() * 2);
        for unit in pending.drain(..) {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        let mut i = 0;
        while i < bytes.len() {
            let b0 = bytes[i];
            let b1 = bytes.get(i + 1).copied().unwrap_or(0);
            let b2 = bytes.get(i + 2).copied().unwrap_or(0);
            out.push(MUTF7_ENCODE[(b0 >> 2) as usize] as char);
            out.push(MUTF7_ENCODE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < bytes.len() {
                out.push(MUTF7_ENCODE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            }
            if i + 2 < bytes.len() {
                out.push(MUTF7_ENCODE[(b2 & 0x3f) as usize] as char);
            }
            i += 3;
        }
        out.push('-');
    };

    for ch in input.chars() {
        let code = ch as u32;
        if (0x20..=0x7E).contains(&code) {
            flush(&mut pending_utf16, &mut out);
            if ch == '&' {
                out.push_str("&-");
            } else {
                out.push(ch);
            }
        } else {
            let mut buf = [0u16; 2];
            pending_utf16.extend_from_slice(ch.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending_utf16, &mut out);
    out
}

pub(crate) fn decode_mutf7(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'&' {
            // Preserve valid UTF-8 characters if server returned UTF8=ACCEPT already.
            if let Some(ch) = input[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            out.push('&');
            i += 2;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'-' {
            end += 1;
        }
        if end >= bytes.len() || end == start {
            out.push('&');
            i += 1;
            continue;
        }
        let encoded = &bytes[start..end];
        if let Some(decoded) = decode_mutf7_block(encoded) {
            out.push_str(&decoded);
            i = end + 1;
        } else {
            out.push('&');
            i += 1;
        }
    }
    out
}

fn decode_mutf7_block(encoded: &[u8]) -> Option<String> {
    let mut raw_bytes = Vec::with_capacity(encoded.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in encoded {
        let val = mutf7_val(byte)? as u32;
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            raw_bytes.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if raw_bytes.len() < 2 {
        return None;
    }
    let units: Vec<u16> = raw_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
        .collect();
    Some(
        char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}

#[derive(Clone, Debug)]
pub(crate) struct RawImapFolder {
    pub raw_name: String,
    pub attributes: Vec<NameAttribute<'static>>,
}

fn matches_name(raw_name: &str, display_name: &str, candidate: &str) -> bool {
    raw_name.eq_ignore_ascii_case(candidate) || display_name.eq_ignore_ascii_case(candidate)
}

fn role_from_special_use(attrs: &[NameAttribute<'_>]) -> Option<FolderRole> {
    for attr in attrs {
        match attr {
            NameAttribute::Drafts => return Some(FolderRole::Drafts),
            NameAttribute::Sent => return Some(FolderRole::Sent),
            NameAttribute::Trash => return Some(FolderRole::Trash),
            NameAttribute::Junk => return Some(FolderRole::Spam),
            NameAttribute::Archive => return Some(FolderRole::Archive),
            _ => {}
        }
    }
    None
}

fn role_from_localized_name(display_name: &str) -> FolderRole {
    let lower = display_name.to_lowercase();
    let leaf = lower
        .rsplit(['/', '.'])
        .next()
        .unwrap_or(lower.as_str())
        .trim();
    match leaf {
        "inbox" | "收件箱" => FolderRole::Inbox,
        "drafts" | "draft" | "草稿箱" | "草稿" => FolderRole::Drafts,
        "sent" | "sent items" | "sent messages" | "sent mail" | "已发送" | "发件箱" => {
            FolderRole::Sent
        }
        "trash" | "deleted" | "deleted items" | "deleted messages" | "已删除" | "废纸篓"
        | "垃圾箱" => FolderRole::Trash,
        "junk" | "spam" | "junk e-mail" | "junk email" | "垃圾邮件" => FolderRole::Spam,
        "archive" | "归档" => FolderRole::Archive,
        _ => FolderRole::Custom,
    }
}

/// 4-tier folder role resolver:
/// 1) RFC 6154 SPECIAL-USE attributes
/// 2) Provider template hints
/// 3) Localized English/Chinese folder names
/// 4) Explicit AccountProfile `drafts_folder` / `sent_folder` override (takes precedence when configured)
pub(crate) fn resolve_folders(
    raw_folders: &[RawImapFolder],
    endpoints: &ResolvedMailEndpoints,
) -> Vec<Folder> {
    let mut folders = Vec::with_capacity(raw_folders.len());
    for entry in raw_folders {
        if entry
            .attributes
            .iter()
            .any(|attr| matches!(attr, NameAttribute::NoSelect))
        {
            continue;
        }
        let display_name = decode_mutf7(&entry.raw_name);
        let role = if endpoints
            .drafts_override
            .as_deref()
            .is_some_and(|ov| matches_name(&entry.raw_name, &display_name, ov))
        {
            FolderRole::Drafts
        } else if endpoints
            .sent_override
            .as_deref()
            .is_some_and(|ov| matches_name(&entry.raw_name, &display_name, ov))
        {
            FolderRole::Sent
        } else if entry.raw_name.eq_ignore_ascii_case("INBOX") {
            FolderRole::Inbox
        } else if let Some(role) = role_from_special_use(&entry.attributes) {
            role
        } else if endpoints
            .drafts_hints
            .iter()
            .any(|hint| matches_name(&entry.raw_name, &display_name, hint))
        {
            FolderRole::Drafts
        } else if endpoints
            .sent_hints
            .iter()
            .any(|hint| matches_name(&entry.raw_name, &display_name, hint))
        {
            FolderRole::Sent
        } else {
            role_from_localized_name(&display_name)
        };

        folders.push(Folder {
            id: entry.raw_name.clone(),
            display_name,
            role,
        });
    }
    folders
}

pub(crate) fn resolve_wire_folder(
    folders: &[Folder],
    requested: &str,
    endpoints: &ResolvedMailEndpoints,
) -> String {
    if requested.eq_ignore_ascii_case("inbox") {
        if let Some(found) = folders.iter().find(|f| f.role == FolderRole::Inbox) {
            return found.id.clone();
        }
        return "INBOX".to_owned();
    }
    if requested.eq_ignore_ascii_case("drafts")
        && let Some(found) = resolve_role_folder(folders, FolderRole::Drafts, endpoints)
    {
        return found;
    }
    if requested.eq_ignore_ascii_case("sent")
        && let Some(found) = resolve_role_folder(folders, FolderRole::Sent, endpoints)
    {
        return found;
    }
    if let Some(exact) = folders
        .iter()
        .find(|f| f.id == requested || f.display_name == requested)
    {
        return exact.id.clone();
    }
    if let Some(ci) = folders.iter().find(|f| {
        f.id.eq_ignore_ascii_case(requested) || f.display_name.eq_ignore_ascii_case(requested)
    }) {
        return ci.id.clone();
    }
    encode_mutf7(requested)
}

pub(crate) fn resolve_role_folder(
    folders: &[Folder],
    role: FolderRole,
    endpoints: &ResolvedMailEndpoints,
) -> Option<String> {
    let explicit = match role {
        FolderRole::Drafts => endpoints.drafts_override.as_deref(),
        FolderRole::Sent => endpoints.sent_override.as_deref(),
        _ => None,
    };
    if let Some(ov) = explicit {
        if let Some(found) = folders
            .iter()
            .find(|f| matches_name(&f.id, &f.display_name, ov))
        {
            return Some(found.id.clone());
        }
        return Some(encode_mutf7(ov));
    }
    folders
        .iter()
        .find(|f| f.role == role)
        .map(|f| f.id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AccountId, ApprovalMode, EmailAddress};

    #[test]
    fn mutf7_codec_matches_rfc3501_and_domestic_folders() {
        assert_eq!(encode_mutf7("草稿箱"), "&g0l6P3ux-");
        assert_eq!(decode_mutf7("&g0l6P3ux-"), "草稿箱");
        assert_eq!(encode_mutf7("已发送"), "&XfJT0ZAB-");
        assert_eq!(decode_mutf7("&XfJT0ZAB-"), "已发送");
        assert_eq!(encode_mutf7("R&D"), "R&-D");
        assert_eq!(decode_mutf7("R&-D"), "R&D");
        assert_eq!(
            encode_mutf7("~peter/mail/台北/日本語"),
            "~peter/mail/&U,BTFw-/&ZeVnLIqe-"
        );
        assert_eq!(
            decode_mutf7("~peter/mail/&U,BTFw-/&ZeVnLIqe-"),
            "~peter/mail/台北/日本語"
        );
        // Malformed input degrades gracefully without panicking.
        assert_eq!(decode_mutf7("bad&unterminated"), "bad&unterminated");
    }

    #[test]
    fn provider_templates_and_four_tier_folder_resolution() {
        for provider in [
            ProviderKind::Netease163,
            ProviderKind::Netease126,
            ProviderKind::NeteaseYeah,
            ProviderKind::NeteaseQiye,
        ] {
            let mut profile = AccountProfile::synthetic(
                AccountId::parse("ne").unwrap(),
                EmailAddress::parse("user@163.com").unwrap(),
                ApprovalMode::HostDelegated,
            );
            profile.provider = provider;
            profile.smtp_auto_saves_to_sent = None;
            let ep = resolve_endpoints(&profile).unwrap();
            assert!(ep.requires_imap_id, "{provider:?} must require IMAP ID");
            assert!(ep.smtp_auto_saves_to_sent);
            assert_eq!(ep.imap.port, 993);
            assert_eq!(ep.smtp.port, 465);
        }

        // Custom provider defaults smtp_auto_saves_to_sent = false.
        let mut custom = AccountProfile::synthetic(
            AccountId::parse("corp").unwrap(),
            EmailAddress::parse("me@corp.example").unwrap(),
            ApprovalMode::HostDelegated,
        );
        custom.provider = ProviderKind::Custom;
        custom.smtp_auto_saves_to_sent = None;
        custom.imap = Some(EndpointConfig {
            host: "imap.corp.example".to_owned(),
            port: 993,
            tls: TlsMode::ImplicitTls,
        });
        custom.smtp = Some(EndpointConfig {
            host: "smtp.corp.example".to_owned(),
            port: 587,
            tls: TlsMode::StartTls,
        });
        custom.drafts_folder = Some("CustomDrafts".to_owned());
        let ep = resolve_endpoints(&custom).unwrap();
        assert!(!ep.requires_imap_id);
        assert!(!ep.smtp_auto_saves_to_sent);

        let raw = vec![
            RawImapFolder {
                raw_name: "INBOX".to_owned(),
                attributes: vec![],
            },
            RawImapFolder {
                raw_name: "&g0l6P3ux-".to_owned(),
                attributes: vec![],
            },
            RawImapFolder {
                raw_name: "&XfJT0ZAB-".to_owned(),
                attributes: vec![NameAttribute::Sent],
            },
            RawImapFolder {
                raw_name: "CustomDrafts".to_owned(),
                attributes: vec![],
            },
            RawImapFolder {
                raw_name: "Container".to_owned(),
                attributes: vec![NameAttribute::NoSelect],
            },
        ];
        let folders = resolve_folders(&raw, &ep);
        assert_eq!(folders.len(), 4);
        assert_eq!(folders[0].role, FolderRole::Inbox);
        assert_eq!(folders[1].display_name, "草稿箱");
        assert_eq!(folders[1].role, FolderRole::Drafts);
        assert_eq!(folders[2].display_name, "已发送");
        assert_eq!(folders[2].role, FolderRole::Sent);
        assert_eq!(
            resolve_role_folder(&folders, FolderRole::Drafts, &ep).as_deref(),
            Some("CustomDrafts")
        );
    }
}
