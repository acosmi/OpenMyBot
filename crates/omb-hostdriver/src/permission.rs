//! Tool-permission relay: permission ids, the read-only rule, notices, surface-specific responses
//! and the decision poll.
use crate::{
    OMB_NOTICE_PERMISSION_V2,
    host::HostProfile,
    protocol::{acp, sdk},
};
use omb_store::{DecidedVia, Decision, StoreError};
use serde_json::Value;
use std::path::Path;
use tokio::time::Instant;

/// Crockford base32 in lower case: no `i`, `l`, `o` or `u`.
const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// `hp` plus ten random lower-case Crockford characters.
pub(crate) fn permission_id() -> String {
    let mut bytes = [0; 10];
    getrandom::fill(&mut bytes).expect("operating system random source");
    let mut id = String::from("hp");
    id.extend(bytes.iter().map(|b| CROCKFORD[usize::from(b & 31)] as char));
    id
}

/// Allowed without the owner only for one of the host's read-only tools whose path field resolves
/// inside the workspace, and for `Glob`, whose pattern neither contains `..` nor starts with `/`.
pub(crate) fn readonly(
    profile: &HostProfile,
    tool_name: &str,
    input: &Value,
    workspace: &Path,
) -> bool {
    if !profile.readonly_tools.contains(&tool_name) {
        return false;
    }
    if tool_name == "Glob"
        && input["pattern"]
            .as_str()
            .is_some_and(|pattern| pattern.contains("..") || pattern.starts_with('/'))
    {
        return false;
    }
    let path = match (
        tool_name,
        &input[if tool_name == "Read" {
            "file_path"
        } else {
            "path"
        }],
    ) {
        (_, Value::String(path)) => workspace.join(path),
        ("Read", _) => return false,
        (_, Value::Null) => workspace.to_path_buf(),
        _ => return false,
    };
    std::fs::canonicalize(path).is_ok_and(|real| real.starts_with(workspace))
}

/// The notice with the host's display name, the run's first 8 characters, the tool and the id;
/// `{expires}` stays for the store.
pub(crate) fn notice(
    profile: &HostProfile,
    run_id: &str,
    tool_name: &str,
    permission_id: &str,
) -> String {
    let run: String = run_id.chars().take(8).collect();
    OMB_NOTICE_PERMISSION_V2
        .replace("{host}", profile.display_name)
        .replace("{run}", &run)
        .replace("{tool}", tool_name)
        .replace("{id}", permission_id)
}

/// Wire details needed to answer one child permission request on its driver surface.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum PermissionReplyTarget {
    Sdk {
        request_id: String,
    },
    Acp {
        rpc_id: Value,
        allow_option_id: Option<String>,
        reject_option_id: Option<String>,
    },
}

/// The child's response for a persisted decision.
pub(crate) fn response(
    target: &PermissionReplyTarget,
    decision: Decision,
    via: DecidedVia,
    input: &Value,
) -> Vec<u8> {
    match target {
        PermissionReplyTarget::Sdk { request_id } => match (decision, via) {
            (Decision::Allow, _) => sdk::allow(request_id, input),
            (Decision::Deny, DecidedVia::Timeout) => sdk::deny(request_id, "permission_timeout"),
            (Decision::Deny, DecidedVia::RunStopped) => sdk::deny(request_id, "run_stopped"),
            (Decision::Deny, _) => sdk::deny(request_id, "owner_denied"),
        },
        PermissionReplyTarget::Acp {
            rpc_id,
            allow_option_id,
            reject_option_id,
        } => match (decision, via) {
            (Decision::Allow, _) => match allow_option_id.as_deref() {
                Some(option_id) => acp::permission_selected(rpc_id, option_id),
                None => acp::permission_cancelled(rpc_id),
            },
            (Decision::Deny, DecidedVia::RunStopped) => acp::permission_cancelled(rpc_id),
            (Decision::Deny, _) => match reject_option_id.as_deref() {
                Some(option_id) => acp::permission_selected(rpc_id, option_id),
                None => acp::permission_cancelled(rpc_id),
            },
        },
    }
}

/// A request waiting for the owner.
pub(crate) struct Pending {
    pub(crate) permission_id: String,
    pub(crate) reply_target: PermissionReplyTarget,
    pub(crate) input: Value,
    pub(crate) expires: Instant,
}
/// One poll of a waiting request: the owner's decision, or the timeout denial once expired.
pub(crate) async fn poll(
    store: &tokio_postgres::Client,
    pending: &Pending,
    deadline: Instant,
) -> Result<Option<(Decision, DecidedVia)>, StoreError> {
    if Instant::now() >= pending.expires {
        return omb_store::settle_permission(
            store,
            &pending.permission_id,
            DecidedVia::Timeout,
            deadline,
        )
        .await
        .map(Some);
    }
    omb_store::read_permission(store, &pending.permission_id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{host::profile, jcs, workspace::tests::temp};
    use omb_store::HostKind;
    use serde_json::json;

    #[test]
    fn id_is_hp_plus_ten_lowercase_crockford_characters() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let id = permission_id();
            assert_eq!(id.len(), 12);
            assert!(id.starts_with("hp"));
            assert!(id[2..].bytes().all(|b| CROCKFORD.contains(&b)), "{id}");
            seen.extend(id[2..].chars());
        }
        assert!(!seen.iter().any(|c| "ilou".contains(*c)));
        assert!(seen.len() > 20);
    }

    #[test]
    fn summary_is_truncated_on_utf8_boundary_at_512_bytes() {
        let short = jcs::jcs(&json!({"a": "b"}));
        assert_eq!(jcs::summary(&short), "{\"a\":\"b\"}");
        // `{"k":"` is 6 bytes; 505 ASCII bytes put a 3-byte character across byte 512.
        let value = json!({"k": format!("{}€€", "x".repeat(505))});
        let summary = jcs::summary(&jcs::jcs(&value));
        assert_eq!(summary.len(), 511);
        assert_eq!(summary, format!("{{\"k\":\"{}", "x".repeat(505)));
    }

    #[test]
    fn input_sha256_is_over_the_full_jcs_bytes_before_truncation() {
        let value = json!({"content": "y".repeat(2000), "file_path": "a.txt"});
        let bytes = jcs::jcs(&value);
        assert!(bytes.len() > 512);
        use sha2::Digest;
        let expected: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        assert_eq!(jcs::input_sha256(&bytes), expected);
        let other =
            jcs::jcs(&json!({"content": format!("{}z", "y".repeat(1999)), "file_path": "a.txt"}));
        assert_eq!(jcs::summary(&bytes), jcs::summary(&other));
        assert_ne!(jcs::input_sha256(&bytes), jcs::input_sha256(&other));
    }

    #[test]
    fn readonly_rule_requires_tool_set_and_realpath_inside_workspace() {
        let root = temp("ro");
        let outside = temp("ro-out");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/a.rs"), "x").unwrap();
        std::fs::write(outside.join("secret"), "x").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), root.join("src/link")).unwrap();
        let workspace = std::fs::canonicalize(&root).unwrap();
        let crab = profile(HostKind::Crabcode);
        let file = workspace.join("src/a.rs");
        assert!(readonly(
            crab,
            "Read",
            &json!({"file_path": file}),
            &workspace
        ));
        assert!(readonly(
            crab,
            "Read",
            &json!({"file_path": "src/a.rs"}),
            &workspace
        ));
        assert!(readonly(
            crab,
            "Grep",
            &json!({"pattern": "x", "path": "src"}),
            &workspace
        ));
        assert!(readonly(crab, "Grep", &json!({"pattern": "x"}), &workspace));
        assert!(readonly(
            crab,
            "Glob",
            &json!({"pattern": "**/*.rs"}),
            &workspace
        ));
        assert!(readonly(crab, "LS", &json!({}), &workspace));
        // Claude Code lists no `LS`; its other read-only tools follow the same path rule.
        let claude = profile(HostKind::Claude);
        assert!(!readonly(claude, "LS", &json!({}), &workspace));
        assert!(readonly(
            claude,
            "Read",
            &json!({"file_path": "src/a.rs"}),
            &workspace
        ));
        assert!(!readonly(
            claude,
            "Read",
            &json!({"file_path": "src/link"}),
            &workspace
        ));
        // DeepSeek Harness lists no read-only tools: every tool waits for the owner.
        let dsh = profile(HostKind::Dsh);
        for tool in ["Read", "Grep", "Glob", "LS", "Write"] {
            assert!(
                !readonly(dsh, tool, &json!({"file_path": "src/a.rs"}), &workspace),
                "{tool}"
            );
        }
        assert!(!readonly(
            crab,
            "Write",
            &json!({"file_path": file}),
            &workspace
        ));
        assert!(!readonly(
            crab,
            "Bash",
            &json!({"command": "ls"}),
            &workspace
        ));
        assert!(!readonly(crab, "Read", &json!({}), &workspace));
        assert!(!readonly(
            crab,
            "Read",
            &json!({"file_path": "src/missing.rs"}),
            &workspace
        ));
        assert!(!readonly(
            crab,
            "Read",
            &json!({"file_path": "src/link"}),
            &workspace
        ));
        assert!(!readonly(
            crab,
            "Read",
            &json!({"file_path": outside.join("secret")}),
            &workspace
        ));
        assert!(!readonly(
            crab,
            "LS",
            &json!({"path": "src/../.."}),
            &workspace
        ));
        assert!(!readonly(crab, "Grep", &json!({"path": 7}), &workspace));
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn glob_pattern_with_dotdot_substring_or_leading_slash_waits_for_human() {
        let root = temp("glob");
        let workspace = std::fs::canonicalize(&root).unwrap();
        let crab = profile(HostKind::Crabcode);
        assert!(readonly(
            crab,
            "Glob",
            &json!({"pattern": "src/*.rs"}),
            &workspace
        ));
        for pattern in ["../*", "a..b", "src/**/..", "/etc/*"] {
            assert!(
                !readonly(crab, "Glob", &json!({"pattern": pattern}), &workspace),
                "{pattern}"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn responses_match_sdk_and_acp_wire_shapes() {
        let input = json!({"file_path": "a.txt", "content": "z"});
        let decode = |bytes: Vec<u8>| serde_json::from_slice::<Value>(&bytes).unwrap();
        let sdk_target = PermissionReplyTarget::Sdk {
            request_id: "r1".into(),
        };
        assert_eq!(
            decode(response(
                &sdk_target,
                Decision::Allow,
                DecidedVia::Cli,
                &input
            ))["response"]["response"],
            json!({"behavior": "allow", "updatedInput": input})
        );
        for (via, code) in [
            (DecidedVia::Cli, "owner_denied"),
            (DecidedVia::Timeout, "permission_timeout"),
            (DecidedVia::RunStopped, "run_stopped"),
        ] {
            assert_eq!(
                decode(response(&sdk_target, Decision::Deny, via, &input))["response"]["response"],
                json!({"behavior": "deny", "message": code})
            );
        }

        let acp_target = PermissionReplyTarget::Acp {
            rpc_id: json!(42),
            allow_option_id: Some("allow-once".into()),
            reject_option_id: Some("reject-once".into()),
        };
        assert_eq!(
            decode(response(
                &acp_target,
                Decision::Allow,
                DecidedVia::Cli,
                &input
            )),
            json!({"jsonrpc": "2.0", "id": 42, "result": {"outcome": {"outcome": "selected", "optionId": "allow-once"}}})
        );
        for via in [DecidedVia::Cli, DecidedVia::Timeout] {
            assert_eq!(
                decode(response(&acp_target, Decision::Deny, via, &input)),
                json!({"jsonrpc": "2.0", "id": 42, "result": {"outcome": {"outcome": "selected", "optionId": "reject-once"}}})
            );
        }
        assert_eq!(
            decode(response(
                &acp_target,
                Decision::Deny,
                DecidedVia::RunStopped,
                &input
            )),
            json!({"jsonrpc": "2.0", "id": 42, "result": {"outcome": {"outcome": "cancelled"}}})
        );
        let no_once = PermissionReplyTarget::Acp {
            rpc_id: json!(43),
            allow_option_id: None,
            reject_option_id: None,
        };
        assert_eq!(
            decode(response(&no_once, Decision::Allow, DecidedVia::Cli, &input)),
            json!({"jsonrpc": "2.0", "id": 43, "result": {"outcome": {"outcome": "cancelled"}}})
        );
    }

    #[test]
    fn notice_text_fills_host_tool_and_id_into_the_constant() {
        let crab = profile(HostKind::Crabcode);
        assert_eq!(
            notice(crab, "3b5a3661-5a30-58d9", "Write", "hp0123456789"),
            "wrok Code run 3b5a3661 请求使用工具 Write，许可 hp0123456789，{expires} 到期。在本机执行 openmybot approve hp0123456789 放行，或 openmybot deny hp0123456789 拒绝；渠道回复不构成批准。"
        );
        for (kind, prefix) in [
            (HostKind::Claude, "Claude Code run r1 请求使用工具 Bash，"),
            (HostKind::Dsh, "DeepSeek Harness run r1 请求使用工具 Bash，"),
        ] {
            let text = notice(profile(kind), "r1", "Bash", "hp0000000001");
            assert!(text.starts_with(prefix), "{text}");
            assert!(
                text.contains("{expires}")
                    && !text.contains("{host}")
                    && !text.contains("{run}")
                    && !text.contains("{tool}")
            );
            assert!(text.ends_with("渠道回复不构成批准。"));
        }
    }
}
