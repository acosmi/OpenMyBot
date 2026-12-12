//! Tool-permission relay: automatic decisions, permission ids, notices, wire replies and polling.
use crate::{
    OMB_NOTICE_PERMISSION_V2,
    host::HostProfile,
    protocol::{acp, sdk},
};
use omb_store::{DecidedVia, Decision, StoreError};
use serde_json::Value;
use std::{
    borrow::Cow,
    path::{Component, Path, PathBuf},
};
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

pub(crate) fn sensitive_roots(
    data_dir: &Path,
    owner_home: &Path,
    connector_state_dir: Option<&Path>,
) -> impl Iterator<Item = PathBuf> {
    [
        data_dir.to_path_buf(),
        owner_home.join(".ssh"),
        owner_home.join(".aws"),
        owner_home.join(".gnupg"),
        owner_home.join("Library/Keychains"),
    ]
    .into_iter()
    .chain(connector_state_dir.map(Path::to_path_buf))
}

/// Resolve existing components in filesystem order, then normalize the missing suffix. A
/// dangling link may be the destination of a write, so follow its stored target as well.
fn resolve_existing_prefix(path: &Path, workspace: &Path) -> PathBuf {
    let mut path = Cow::Borrowed(path);
    // As on Unix path lookup, a symlink cycle has a finite traversal limit.
    'links: for _ in 0..40 {
        if let Ok(real) = std::fs::canonicalize(&path) {
            return real;
        }
        let (mut real, relative) = if let Ok(relative) = path.strip_prefix(workspace) {
            (workspace.to_path_buf(), relative)
        } else {
            let root = Path::new("/");
            (root.to_path_buf(), path.strip_prefix(root).unwrap_or(&path))
        };
        let mut parts = relative.components();
        let mut missing = 0usize;
        while let Some(part) = parts.next() {
            if part == Component::ParentDir {
                real.pop();
                missing = missing.saturating_sub(1);
                continue;
            }
            real.push(part.as_os_str());
            if missing != 0 {
                missing += 1;
                continue;
            }
            if !parts.as_path().as_os_str().is_empty()
                && let Ok(prefix) = std::fs::canonicalize(&real)
            {
                real = prefix;
                continue;
            }
            if let Ok(target) = std::fs::read_link(&real) {
                real.pop();
                path = Cow::Owned(real.join(target).join(parts.as_path()));
                continue 'links;
            }
            // Skip lookups below a missing component unless `..` returns to an existing prefix.
            missing = 1;
        }
        return real;
    }
    path.into_owned()
}

/// Scan literal words in command strings, including quoted paths, escaped spaces, assignments
/// and redirections. This does not run the command or expand arbitrary shell expressions.
fn shell_words_contain(text: &str, contains: impl Fn(&str) -> bool) -> bool {
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            word.push(ch);
            escaped = false;
            continue;
        }
        match (quote, ch) {
            (Some(delimiter), ch) if delimiter == ch => quote = None,
            (None, '\'' | '"') => quote = Some(ch),
            (Some('\''), _) => word.push(ch),
            (_, '\\') => escaped = true,
            (None, ch)
                if ch.is_whitespace()
                    || matches!(ch, '=' | '<' | '>' | '|' | '&' | ';' | '(' | ')' | '`') =>
            {
                if !word.is_empty() && contains(&word) {
                    return true;
                }
                word.clear();
            }
            _ => word.push(ch),
        }
    }
    !word.is_empty() && contains(&word)
}

pub(crate) fn touches_sensitive_path(
    tool_name: &str,
    input: &Value,
    workspace: &Path,
    data_dir: &Path,
    owner_home: &Path,
    child_home: &Path,
    connector_state_dir: Option<&Path>,
) -> bool {
    let roots = sensitive_roots(data_dir, owner_home, connector_state_dir)
        .map(|root| {
            let resolved = resolve_existing_prefix(&root, workspace);
            (root, resolved)
        })
        .collect::<Vec<_>>();
    let blocked = |path: &Path, recursive: bool| {
        (roots.iter().any(|(root, _)| path.starts_with(root))
            && !path
                .components()
                .any(|component| component == Component::ParentDir))
            || {
                let real = resolve_existing_prefix(path, workspace);
                roots.iter().any(|(_, root)| {
                    real.starts_with(root) || (recursive && root.starts_with(&real))
                })
            }
    };
    if blocked(workspace, false) {
        return true;
    }
    let path_word = |word: &str, recursive: bool| {
        // A whole input string can also be a file body. Only try words of pathname length.
        if (word.is_empty() && !recursive) || word.len() > 4096 || word.contains('\0') {
            return false;
        }
        let word = word
            .strip_prefix("file://localhost")
            .or_else(|| word.strip_prefix("file://"))
            .filter(|path| path.starts_with('/'))
            .unwrap_or(word);
        let suffix = |prefix| {
            word.strip_prefix(prefix)
                .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
                .map(|suffix| suffix.trim_start_matches('/'))
        };
        if let Some(relative) = ["~", "$HOME", "${HOME}"].into_iter().find_map(suffix) {
            return blocked(&owner_home.join(relative), recursive)
                || (child_home != owner_home && blocked(&child_home.join(relative), recursive));
        }
        let relative = ["$PWD", "${PWD}"]
            .into_iter()
            .find_map(suffix)
            .unwrap_or(word);
        blocked(&workspace.join(relative), recursive)
    };
    // A recursive search can access a protected directory below its requested root.
    let search_root = match (tool_name, &input["path"]) {
        ("Grep" | "Glob", Value::String(path)) => Some(path.as_str()),
        ("Grep" | "Glob", Value::Null) => Some(""),
        _ => None,
    };
    if search_root.is_some_and(|path| path_word(path, true)) {
        return true;
    }
    let literal_path = |word: &str| path_word(word, false);
    let command_tool = tool_name.eq_ignore_ascii_case("bash")
        || matches!(
            tool_name,
            "command"
                | "shell"
                | "terminal"
                | "execute_command"
                | "run_command"
                | "run_shell_command"
        );
    let mut pending = vec![(input, command_tool)];
    while let Some((value, command)) = pending.pop() {
        match value {
            Value::String(text) => {
                if (search_root != Some(text.as_str()) && literal_path(text))
                    || (command
                        && shell_words_contain(text, |word| {
                            literal_path(word)
                                || (word.chars().any(char::is_whitespace)
                                    && shell_words_contain(word, literal_path))
                        }))
                {
                    return true;
                }
            }
            Value::Array(values) => pending.extend(values.iter().map(|value| (value, command))),
            Value::Object(values) => pending.extend(values.iter().map(|(name, value)| {
                (
                    value,
                    command
                        || matches!(
                            name.as_str(),
                            "command"
                                | "cmd"
                                | "script"
                                | "argv"
                                | "shell_command"
                                | "shellCommand"
                        ),
                )
            })),
            _ => {}
        }
    }
    false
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
    fn sensitive_paths_resolve_nested_inputs_commands_and_missing_targets() {
        let owner_home = temp("sensitive");
        let data_dir = owner_home.join("Library/Application Support/OpenMyBot");
        let isolated_home = data_dir.join("hosts/dsh/home");
        let workspace = owner_home.join("ws");
        for dir in [
            &data_dir,
            &workspace,
            &isolated_home,
            &owner_home.join(".ssh"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let workspace = std::fs::canonicalize(workspace).unwrap();
        let token = data_dir.join("run/control.token");
        use std::os::unix::fs::symlink;
        symlink(&data_dir, workspace.join("data alias")).unwrap();
        symlink(&token, workspace.join("dangling")).unwrap();
        symlink(owner_home.join(".ssh"), workspace.join("ssh")).unwrap();

        for (tool, input) in [
            (
                "Read",
                json!({"file_path": "src/lib.rs", "args": [{"some_field": [token]}]}),
            ),
            (
                "Write",
                json!({"file_path": "../Library/Application Support/OpenMyBot/keys/new/key"}),
            ),
            (
                "Write",
                json!({"file_path": "data alias/pg/missing/nested"}),
            ),
            (
                "Write",
                json!({"file_path": "missing/../data alias/keys/new"}),
            ),
            ("Write", json!({"file_path": "dangling"})),
            ("Read", json!({"file_path": "ssh/no/such/file"})),
            ("Read", json!({"file_path": owner_home.join(".aws/config")})),
            (
                "Read",
                json!({"file_path": owner_home.join("Library/Keychains/item")}),
            ),
            ("custom", json!([{"args": ["~/.gnupg/new/key"]}])),
            ("Bash", json!({"command": "cat ~/.ssh/config"})),
            ("command", json!(r#"cat "${HOME}/.aws/credentials""#)),
            (
                "custom",
                json!({"nested": [{"cmd": "printf x >data\\ alias/run/no-token"}]}),
            ),
            (
                "command",
                json!({"command": format!("copy --output=\"{}\"", token.display())}),
            ),
            (
                "command",
                json!(format!("sh -c 'cat \"{}\"'", token.display())),
            ),
            ("read_file", json!(format!("file://{}", token.display()))),
        ] {
            for home in [&owner_home, &isolated_home] {
                assert!(
                    touches_sensitive_path(
                        tool,
                        &input,
                        &workspace,
                        &data_dir,
                        &owner_home,
                        home,
                        None
                    ),
                    "{tool}: {input}"
                );
            }
        }
        if owner_home.join(".SSH").is_dir() {
            assert!(touches_sensitive_path(
                "Read",
                &json!(owner_home.join(".SSH/missing/file")),
                &workspace,
                &data_dir,
                &owner_home,
                &owner_home,
                None,
            ));
        }
        assert!(touches_sensitive_path(
            "LS",
            &json!({}),
            &std::fs::canonicalize(&data_dir).unwrap(),
            &data_dir,
            &owner_home,
            &owner_home,
            None,
        ));
        assert!(touches_sensitive_path(
            "write_file",
            &json!("~/new.txt"),
            &workspace,
            &data_dir,
            &owner_home,
            &isolated_home,
            None,
        ));
        for (tool, input) in [
            ("Read", json!("src/missing.txt")),
            ("Read", json!("../.ssh-notes/missing.txt")),
            (
                "Read",
                json!("../Library/Application Support/OpenMyBot-extra/file"),
            ),
            ("command", json!("cat src/notes.txt")),
            (
                "Write",
                json!({"content": "example text mentioning ~/.ssh", "file_path": "notes.txt"}),
            ),
        ] {
            assert!(
                !touches_sensitive_path(
                    tool,
                    &input,
                    &workspace,
                    &data_dir,
                    &owner_home,
                    &owner_home,
                    None,
                ),
                "{tool}: {input}"
            );
        }
        std::fs::remove_dir_all(owner_home).unwrap();
    }

    #[test]
    fn recursive_search_rejects_protected_subtrees_from_default_and_explicit_roots() {
        let owner = temp("recursive-search");
        let workspace = owner.join("ws");
        let data_dir = workspace.join("settings/private-data");
        let other_data = owner.join("outside-data");
        let safe = workspace.join("src");
        let keys = workspace.join("managed/keys");
        for dir in [&data_dir, &other_data, &safe, &keys] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(&keys, owner.join(".aws")).unwrap();
        let workspace = std::fs::canonicalize(workspace).unwrap();

        for tool in ["Grep", "Glob"] {
            for input in [
                json!({"pattern": "**/*"}),
                json!({"path": ".", "pattern": "**/*"}),
                json!({"path": "", "pattern": "**/*"}),
                json!({"path": "settings", "pattern": "**/*"}),
            ] {
                assert!(
                    touches_sensitive_path(
                        tool, &input, &workspace, &data_dir, &owner, &owner, None
                    ),
                    "{tool}: {input}"
                );
            }
            assert!(touches_sensitive_path(
                tool,
                &json!({"path": "managed", "pattern": "**/*"}),
                &workspace,
                &other_data,
                &owner,
                &owner,
                None,
            ));
            let safe_input = json!({"path": "src", "pattern": "**/*"});
            assert!(!touches_sensitive_path(
                tool,
                &safe_input,
                &workspace,
                &data_dir,
                &owner,
                &owner,
                None,
            ));
            assert!(readonly(
                profile(HostKind::Crabcode),
                tool,
                &safe_input,
                &workspace,
            ));
        }
        assert!(!touches_sensitive_path(
            "LS",
            &json!({}),
            &workspace,
            &data_dir,
            &owner,
            &owner,
            None,
        ));
        std::fs::remove_dir_all(owner).unwrap();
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
        // DeepSeek Harness and Google Antigravity list no read-only tools: every tool waits for the owner.
        for kind in [HostKind::Dsh, HostKind::Agy] {
            let host = profile(kind);
            for tool in ["Read", "Grep", "Glob", "LS", "Write", "read_file"] {
                assert!(
                    !readonly(host, tool, &json!({"file_path": "src/a.rs"}), &workspace),
                    "{kind:?} {tool}"
                );
            }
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
            (HostKind::Dsh, "DeepSeek Harness run r1 请求使用工具 Bash，"),
            (
                HostKind::Agy,
                "Google Antigravity run r1 请求使用工具 Bash，",
            ),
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
