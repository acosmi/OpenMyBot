//! Pluggable tool disclosure boundary and zero-behavior-change pass-through default.
//!
//! `ToolDisclosurePolicy` decouples authoritative PostgreSQL tool grant projection from
//! model-visible tool definition selection and standing-prompt system guidance assembly.
//! It carries zero execution authority: every tool call returned by a provider still
//! passes through the authoritative ACL, CEL policy, human-approval, and durable journal
//! pipeline (`openmybot-application::tool::invoke_tool`).

use std::collections::{BTreeMap, BTreeSet};

use openmybot_contracts::ids::{BotId, DeploymentId, RunId, TenantId};
use openmybot_domain::tool::metadata::Effect;

use crate::builtin_tool_effect;
use crate::provider::{AgentContextError, ProviderMessage, ProviderToolDefinition};

/// Authoritative source family from which a granted tool candidate was projected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolOriginKind {
    /// First-party built-in engine tool (for example `remember`).
    Builtin,
    /// Compiled UI/data component granted to the active Bot.
    CompiledComponent,
    /// Published user/admin sandboxed component granted to the active Bot.
    SandboxedComponent,
    /// Remote MCP Streamable HTTP server tool granted to the active Bot.
    Mcp,
    /// Built-in Google Drive v3 REST adapter tool granted to the active Bot.
    GoogleDriveRest,
}

impl ToolOriginKind {
    /// Stable lowercase telemetry/diagnostic label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::CompiledComponent => "compiled_component",
            Self::SandboxedComponent => "sandboxed_component",
            Self::Mcp => "mcp",
            Self::GoogleDriveRest => "google_drive_rest",
        }
    }
}

/// One granted tool candidate normalized before model-visible disclosure selection.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolCandidate {
    /// Collision-free length-prefixed canonical identifier across all tool origins.
    pub canonical_id: String,
    /// Source catalog family.
    pub origin: ToolOriginKind,
    /// Authoritative `server_id` for [`ToolOriginKind::Mcp`] and [`ToolOriginKind::GoogleDriveRest`].
    pub server_id: Option<String>,
    /// Unprefixed vendor/catalog tool name (used by standing-prompt system guidance).
    pub raw_name: String,
    /// Provider-neutral model-visible tool definition (`name` holds `mcp__...` for MCP tools).
    pub definition: ProviderToolDefinition,
    /// Declared effect classification when known at projection time (`None` for UI components).
    pub effect: Option<Effect>,
}

impl ToolCandidate {
    /// Construct a candidate for a first-party built-in tool.
    #[must_use]
    pub fn builtin(definition: ProviderToolDefinition) -> Self {
        let effect = builtin_tool_effect(&definition.name);
        let raw_name = definition.name.clone();
        let canonical_id = format!("builtin:{}:{raw_name}", raw_name.len());
        Self {
            canonical_id,
            origin: ToolOriginKind::Builtin,
            server_id: None,
            raw_name,
            definition,
            effect,
        }
    }

    /// Construct a candidate for a compiled UI/data component tool.
    #[must_use]
    pub fn compiled_component(definition: ProviderToolDefinition) -> Self {
        let raw_name = definition.name.clone();
        let canonical_id = format!("component:{}:{raw_name}", raw_name.len());
        Self {
            canonical_id,
            origin: ToolOriginKind::CompiledComponent,
            server_id: None,
            raw_name,
            definition,
            effect: None,
        }
    }

    /// Construct a candidate for a published sandboxed component tool.
    #[must_use]
    pub fn sandboxed_component(definition: ProviderToolDefinition) -> Self {
        let raw_name = definition.name.clone();
        let canonical_id = format!("sandboxed:{}:{raw_name}", raw_name.len());
        Self {
            canonical_id,
            origin: ToolOriginKind::SandboxedComponent,
            server_id: None,
            raw_name,
            definition,
            effect: None,
        }
    }

    /// Construct a candidate for a remote MCP server tool.
    #[must_use]
    pub fn mcp(
        server_id: String,
        raw_name: String,
        definition: ProviderToolDefinition,
        effect: Effect,
    ) -> Self {
        let canonical_id = format!(
            "mcp:{}:{server_id}:{}:{raw_name}",
            server_id.len(),
            raw_name.len()
        );
        Self {
            canonical_id,
            origin: ToolOriginKind::Mcp,
            server_id: Some(server_id),
            raw_name,
            definition,
            effect: Some(effect),
        }
    }

    /// Construct a candidate for a Google Drive v3 REST adapter tool.
    #[must_use]
    pub fn google_drive_rest(
        server_id: String,
        raw_name: String,
        definition: ProviderToolDefinition,
        effect: Effect,
    ) -> Self {
        let canonical_id = format!(
            "google_drive_rest:{}:{server_id}:{}:{raw_name}",
            server_id.len(),
            raw_name.len()
        );
        Self {
            canonical_id,
            origin: ToolOriginKind::GoogleDriveRest,
            server_id: Some(server_id),
            raw_name,
            definition,
            effect: Some(effect),
        }
    }
}

/// Non-secret, non-PII run scope and sampling state supplied to [`ToolDisclosurePolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisclosureRunContext {
    /// Configured deployment identifier.
    pub deployment_id: DeploymentId,
    /// Authoritative tenant identifier.
    pub tenant_id: TenantId,
    /// Authoritative Bot identifier.
    pub bot_id: BotId,
    /// Active run identifier.
    pub run_id: RunId,
    /// Closed telemetry label of the resolved [`crate::ProviderRoute`].
    pub route_kind: &'static str,
    /// Zero-based sampling step index within the active run.
    pub sampling_index: u32,
    /// Canonical tool IDs already disclosed in earlier steps of this run.
    pub disclosed_canonical_ids: BTreeSet<String>,
}

/// Borrowed inputs to one synchronous [`ToolDisclosurePolicy::select`] evaluation.
#[derive(Clone, Copy, Debug)]
pub struct DisclosureInput<'a> {
    /// Run and sampling metadata.
    pub run: &'a DisclosureRunContext,
    /// Trimmed Bot `systemPrompt` concatenated with provenance guidance (before tool guidance).
    pub base_standing_prompt: &'a str,
    /// Validated conversation history messages (excluding the leading standing system message).
    pub history_messages: &'a [ProviderMessage],
    /// Complete ordered list of granted tool candidates for this run.
    pub candidates: &'a [ToolCandidate],
}

/// Model-visible prompt and tool surface returned by [`ToolDisclosurePolicy::select`].
#[derive(Clone, Debug, PartialEq)]
pub struct DisclosureOutput {
    /// Complete standing system prompt (`messages[0]`), including any granted-system guidance.
    pub standing_prompt: String,
    /// Ordered model-visible tool definitions to include on `ProviderRequest.tools`.
    pub tools: Vec<ProviderToolDefinition>,
    /// Subset of `tools` names marked for vendor-native deferred schema loading (`defer_loading`).
    pub deferred_tool_names: BTreeSet<String>,
}

/// Pure, synchronous strategy boundary that selects model-visible tools and system guidance.
///
/// Implementations must remain deterministic and free of network or database I/O so they never
/// block tokio worker threads or extend database transaction lifetimes.
pub trait ToolDisclosurePolicy: Send + Sync + core::fmt::Debug {
    /// Produce the standing system prompt and model-visible tool definitions for one sampling step.
    fn select(&self, input: DisclosureInput<'_>) -> Result<DisclosureOutput, AgentContextError>;
}

// SPDX-License-Identifier: MIT
// Source: CopilotKit/openbot@891df72f1827454d8b353d108fe5dd2313b7e30d
// File: server/src/plugins/tools.ts::grantedToolGuidance; translated to validated catalog facts.
/// Append deterministic granted-system guidance for `(server_id, raw_name)` pairs.
///
/// Preserves exact byte-for-byte parity with the original built-in and `remote_ag_ui` standing
/// prompt assembly: systems are ordered lexicographically by `server_id`, tool names within each
/// system preserve caller iteration order, and an empty iterator returns `prompt` untouched.
#[must_use]
pub fn format_granted_system_guidance<'a, I>(mut prompt: String, granted_pairs: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut by_system = BTreeMap::<&'a str, Vec<&'a str>>::new();
    for (server_id, raw_name) in granted_pairs {
        by_system.entry(server_id).or_default().push(raw_name);
    }
    if by_system.is_empty() {
        return prompt;
    }
    let mut guidance = vec![
        "You can reach these systems directly, as the person asking, with their own access:"
            .to_owned(),
    ];
    for (system, names) in by_system {
        guidance.push(format!("- {system}: {}", names.join(", ")));
    }
    guidance.extend([
        "Use them for anything about those systems. Do NOT browse to one of their websites instead: your".to_owned(),
        "browser is signed in as nobody, so it sees less than these tools do and will meet a sign-in wall".to_owned(),
        "that connecting an account has already solved.".to_owned(),
        "If one of these systems is involved and no tool above covers the part you need, that is a".to_owned(),
        "missing grant and not something to work around. Say so plainly, name the capability you would".to_owned(),
        "need, and say an administrator can grant it on that connector. Do not reach for the browser, do".to_owned(),
        "not ask the person to sign in, and do not ask them to fetch it for you: they already have the".to_owned(),
        "access, and the thing that is missing is yours, not theirs.".to_owned(),
    ]);
    prompt.push_str("\n\n");
    prompt.push_str(&guidance.join("\n"));
    prompt
}

/// Default zero-behavior-change policy that discloses every granted candidate in original order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PassThroughDisclosurePolicy;

impl ToolDisclosurePolicy for PassThroughDisclosurePolicy {
    fn select(&self, input: DisclosureInput<'_>) -> Result<DisclosureOutput, AgentContextError> {
        let external_pairs =
            input
                .candidates
                .iter()
                .filter_map(|candidate| match candidate.origin {
                    ToolOriginKind::Mcp | ToolOriginKind::GoogleDriveRest => candidate
                        .server_id
                        .as_deref()
                        .map(|server_id| (server_id, candidate.raw_name.as_str())),
                    ToolOriginKind::Builtin
                    | ToolOriginKind::CompiledComponent
                    | ToolOriginKind::SandboxedComponent => None,
                });
        let standing_prompt =
            format_granted_system_guidance(input.base_standing_prompt.to_owned(), external_pairs);
        let tools = input
            .candidates
            .iter()
            .map(|candidate| candidate.definition.clone())
            .collect();
        Ok(DisclosureOutput {
            standing_prompt,
            tools,
            deferred_tool_names: BTreeSet::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::provider::ProviderMessageRole;
    use crate::remember_provider_tool;

    fn sample_run_context(sampling_index: u32) -> DisclosureRunContext {
        DisclosureRunContext {
            deployment_id: DeploymentId::new("dep-1"),
            tenant_id: TenantId::new("tenant-1"),
            bot_id: BotId::new("bot-1"),
            run_id: RunId::new("run-1"),
            route_kind: "managed",
            sampling_index,
            disclosed_canonical_ids: BTreeSet::new(),
        }
    }

    fn tool_def(name: &str, desc: &str) -> ProviderToolDefinition {
        ProviderToolDefinition {
            name: name.to_owned(),
            description: desc.to_owned(),
            input_schema: json!({"type": "object"}),
        }
    }

    #[test]
    fn length_prefixed_canonical_id_prevents_delimiter_collision() {
        let left = ToolCandidate::mcp(
            "a:b".to_owned(),
            "c".to_owned(),
            tool_def("mcp__ab__c", "left"),
            Effect::Read,
        );
        let right = ToolCandidate::mcp(
            "a".to_owned(),
            "b:c".to_owned(),
            tool_def("mcp__a__bc", "right"),
            Effect::Read,
        );
        assert_eq!(left.canonical_id, "mcp:3:a:b:1:c");
        assert_eq!(right.canonical_id, "mcp:1:a:3:b:c");
        assert_ne!(left.canonical_id, right.canonical_id);

        let drive = ToolCandidate::google_drive_rest(
            "google_drive".to_owned(),
            "files.list".to_owned(),
            tool_def("mcp__google_drive__files.list", "drive list"),
            Effect::Read,
        );
        assert_eq!(
            drive.canonical_id,
            "google_drive_rest:12:google_drive:10:files.list"
        );
        assert_eq!(drive.origin.as_str(), "google_drive_rest");

        let remember = ToolCandidate::builtin(remember_provider_tool());
        assert_eq!(remember.canonical_id, "builtin:8:remember");
        assert_eq!(remember.effect, Some(Effect::Write));
    }

    #[test]
    fn pass_through_policy_preserves_exact_standing_prompt_and_tool_order() {
        let run = sample_run_context(0);
        let base = "Be concise.\n\nProvenance paragraph.";
        let candidates = vec![
            ToolCandidate::builtin(remember_provider_tool()),
            ToolCandidate::compiled_component(tool_def("showCard", "Render card")),
            ToolCandidate::sandboxed_component(tool_def("custom_chart", "Render chart")),
            ToolCandidate::mcp(
                "zendesk".to_owned(),
                "search_tickets".to_owned(),
                tool_def("mcp__zendesk__search_tickets", "Search tickets"),
                Effect::Read,
            ),
            ToolCandidate::google_drive_rest(
                "google_drive".to_owned(),
                "files_search".to_owned(),
                tool_def("mcp__google_drive__files_search", "Search Drive"),
                Effect::Read,
            ),
            ToolCandidate::mcp(
                "zendesk".to_owned(),
                "reply_ticket".to_owned(),
                tool_def("mcp__zendesk__reply_ticket", "Reply ticket"),
                Effect::Write,
            ),
        ];
        let output = PassThroughDisclosurePolicy
            .select(DisclosureInput {
                run: &run,
                base_standing_prompt: base,
                history_messages: &[],
                candidates: &candidates,
            })
            .unwrap();

        let names: Vec<&str> = output.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "remember",
                "showCard",
                "custom_chart",
                "mcp__zendesk__search_tickets",
                "mcp__google_drive__files_search",
                "mcp__zendesk__reply_ticket",
            ]
        );
        assert!(output.deferred_tool_names.is_empty());
        assert!(output.standing_prompt.starts_with(base));
        assert!(output.standing_prompt.contains(
            "You can reach these systems directly, as the person asking, with their own access:\n\
             - google_drive: files_search\n\
             - zendesk: search_tickets, reply_ticket\n"
        ));
    }

    #[test]
    fn empty_candidates_omb_daemon_path_leaves_prompt_and_tools_untouched() {
        let run = DisclosureRunContext {
            route_kind: "extension",
            ..sample_run_context(0)
        };
        let base = "OpenMyBot delegated host prompt.";
        let output = PassThroughDisclosurePolicy
            .select(DisclosureInput {
                run: &run,
                base_standing_prompt: base,
                history_messages: &[],
                candidates: &[],
            })
            .unwrap();
        assert_eq!(output.standing_prompt, base);
        assert!(output.tools.is_empty());
        assert!(output.deferred_tool_names.is_empty());
    }

    #[test]
    fn custom_policy_can_subset_tools_inspect_history_and_mark_deferred_names() {
        #[derive(Debug)]
        struct ReadOnlyUnlessWriteRequested;

        impl ToolDisclosurePolicy for ReadOnlyUnlessWriteRequested {
            fn select(
                &self,
                input: DisclosureInput<'_>,
            ) -> Result<DisclosureOutput, AgentContextError> {
                let write_requested = input.history_messages.iter().any(|msg| {
                    msg.role == ProviderMessageRole::User && msg.content.contains("update")
                });
                let mut tools = Vec::new();
                let mut deferred = BTreeSet::new();
                let mut pairs = Vec::new();
                for candidate in input.candidates {
                    let include_active = write_requested || candidate.effect == Some(Effect::Read);
                    if include_active {
                        tools.push(candidate.definition.clone());
                        if let Some(server_id) = candidate.server_id.as_deref() {
                            pairs.push((server_id, candidate.raw_name.as_str()));
                        }
                    } else {
                        tools.push(candidate.definition.clone());
                        deferred.insert(candidate.definition.name.clone());
                    }
                }
                Ok(DisclosureOutput {
                    standing_prompt: format_granted_system_guidance(
                        input.base_standing_prompt.to_owned(),
                        pairs,
                    ),
                    tools,
                    deferred_tool_names: deferred,
                })
            }
        }

        let candidates = vec![
            ToolCandidate::mcp(
                "github".to_owned(),
                "get_issue".to_owned(),
                tool_def("mcp__github__get_issue", "Read issue"),
                Effect::Read,
            ),
            ToolCandidate::mcp(
                "github".to_owned(),
                "close_issue".to_owned(),
                tool_def("mcp__github__close_issue", "Close issue"),
                Effect::Write,
            ),
        ];
        let run = sample_run_context(0);
        let read_turn = [ProviderMessage {
            role: ProviderMessageRole::User,
            content: "show issue #42".to_owned(),
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
            reasoning_blocks: Vec::new(),
        }];
        let out_read = ReadOnlyUnlessWriteRequested
            .select(DisclosureInput {
                run: &run,
                base_standing_prompt: "Base.",
                history_messages: &read_turn,
                candidates: &candidates,
            })
            .unwrap();
        assert_eq!(out_read.tools.len(), 2);
        assert_eq!(
            out_read.deferred_tool_names,
            BTreeSet::from(["mcp__github__close_issue".to_owned()])
        );
        assert!(out_read.standing_prompt.contains("- github: get_issue\n"));
        assert!(!out_read.standing_prompt.contains("close_issue"));
    }
}
