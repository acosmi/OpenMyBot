//! First-party built-in tool catalog and the narrow ports their executors need.

use core::time::Duration;

use async_trait::async_trait;
use openmybot_contracts::auth::AuthGeneration;
use openmybot_contracts::error::AppError;
use openmybot_contracts::ids::{
    ActorId, AttemptId, BotId, CapabilityId, CatalogGeneration, ComputerId, DeploymentId,
    PolicyDecisionId, RunId, TenantId, ThreadId, ToolCallId,
};
use openmybot_contracts::memory::{MemoryKind, MemorySensitivity};
use openmybot_domain::audit::hash::Sha256Digest;
use openmybot_domain::tool::metadata::{
    ApprovalClass, Effect, EffectClassification, Idempotency, ResourceLockKey, SandboxRequirement,
    ToolLimits, ToolMetadata, ToolMetadataError, ToolName,
};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::native::{
    MAX_NATIVE_INSERT_TEXT_BYTES, MAX_NATIVE_OBSERVATION_OUTPUT_BYTES,
    MAX_NATIVE_TARGET_HANDLE_BYTES, NativeToolAction,
};
use crate::ports::MemoryAdministrationError;
use crate::provider::ProviderToolDefinition;
use crate::tool::BrowserKey;
use crate::use_cases::memory::{validate_content, validate_tags};

/// Stable first-party catalog name for the explicit memory tool.
pub const REMEMBER_TOOL_NAME: &str = "remember";
/// Stable first-party catalog name for listing authorized native target windows (`spec revision R491`).
pub const NATIVE_LIST_TARGETS_TOOL_NAME: &str = "native_list_targets";
/// Stable first-party catalog name for observing an authorized native window (`spec revision R491`).
pub const NATIVE_OBSERVE_TOOL_NAME: &str = "native_observe";
/// Stable first-party catalog name for executing an allowlisted native AX action (`spec revision R491`).
pub const NATIVE_PERFORM_ACTION_TOOL_NAME: &str = "native_perform_action";
/// Stable first-party catalog name for browser navigation (`spec revision R487`).
pub const COMPUTER_NAVIGATE_TOOL_NAME: &str = "computer_navigate";
/// Stable first-party catalog name for browser accessibility snapshots (`spec revision R487`).
pub const COMPUTER_SNAPSHOT_TOOL_NAME: &str = "computer_snapshot";
/// Stable first-party catalog name for browser document text reads (`spec revision R487`).
pub const COMPUTER_READ_TOOL_NAME: &str = "computer_read";
/// Stable first-party catalog name for browser element clicks (`spec revision R487`).
pub const COMPUTER_CLICK_TOOL_NAME: &str = "computer_click";
/// Stable first-party catalog name for browser element text typing (`spec revision R487`).
pub const COMPUTER_TYPE_TOOL_NAME: &str = "computer_type";
/// Stable first-party catalog name for browser element key presses (`spec revision R487`).
pub const COMPUTER_KEY_TOOL_NAME: &str = "computer_key";
/// Maximum WHATWG-serialized URL byte length accepted by `computer_navigate` (`spec revision R487`).
pub const MAX_COMPUTER_NAVIGATE_URL_BYTES: usize = 2048;
/// Maximum UTF-8 text byte length accepted by `computer_type` (`spec revision R487`).
pub const MAX_COMPUTER_TYPE_TEXT_BYTES: usize = 8192;
/// Maximum byte length for browser tool `target` strings (`<computer_id>/<generation>/<tab_id>`).
pub const MAX_COMPUTER_TARGET_BYTES: usize = 256;
/// Maximum byte length for browser element `ref` strings.
pub const MAX_COMPUTER_REF_BYTES: usize = 128;
/// Maximum byte length for browser snapshot/read pagination cursors.
pub const MAX_COMPUTER_CURSOR_BYTES: usize = 256;
/// Maximum model-visible byte length for `name` and `value` in `computer_snapshot` output (`spec revision R487`).
pub const MAX_COMPUTER_SNAPSHOT_FIELD_BYTES: usize = 160;
/// First-party catalog generation. Bumped whenever built-in schema/metadata semantics change.
pub const BUILTIN_TOOL_CATALOG_GENERATION: u64 = 3;

/// Scope vocabulary exposed to the model. Concrete IDs always come from the active run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RememberToolScope {
    /// All of the current user's agents.
    User,
    /// The authoritative Bot of the active run.
    Bot,
    /// The authoritative thread of the active run.
    Thread,
}

/// Closed, model-supplied arguments for the explicit `remember` tool.
#[derive(Clone, PartialEq, Eq)]
pub struct RememberToolArguments {
    memory_kind: MemoryKind,
    scope: RememberToolScope,
    content: String,
    tags: Vec<String>,
    sensitivity: MemorySensitivity,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RememberToolWire {
    memory_kind: MemoryKind,
    scope: RememberToolScope,
    content: String,
    tags: Vec<String>,
    sensitivity: MemorySensitivity,
}

impl core::fmt::Debug for RememberToolArguments {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RememberToolArguments")
            .field("memory_kind", &self.memory_kind)
            .field("scope", &self.scope)
            .field("content_bytes", &self.content.len())
            .field("tag_count", &self.tags.len())
            .field("sensitivity", &self.sensitivity)
            .finish()
    }
}

impl RememberToolArguments {
    /// Memory kind.
    #[must_use]
    pub const fn memory_kind(&self) -> MemoryKind {
        self.memory_kind
    }

    /// Requested scope class; target IDs are never model supplied.
    #[must_use]
    pub const fn scope(&self) -> RememberToolScope {
        self.scope
    }

    /// Validated content.
    #[must_use]
    pub fn content(&self) -> &str {
        &self.content
    }

    /// Validated tags.
    #[must_use]
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// Sensitivity.
    #[must_use]
    pub const fn sensitivity(&self) -> MemorySensitivity {
        self.sensitivity
    }
}

/// Parse and apply the same byte/tag limits as the explicit-memory application use case.
pub fn parse_remember_tool_arguments(value: &Value) -> Result<RememberToolArguments, AppError> {
    let wire: RememberToolWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    let mut arguments = RememberToolArguments {
        memory_kind: wire.memory_kind,
        scope: wire.scope,
        content: wire.content,
        tags: wire.tags,
        sensitivity: wire.sensitivity,
    };
    validate_content(&arguments.content)?;
    validate_tags(&arguments.tags)?;
    arguments.tags.sort();
    arguments.tags.dedup();
    Ok(arguments)
}

/// Provider-visible remember definition. The same schema bytes feed [`remember_tool_metadata`].
#[must_use]
pub fn remember_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: REMEMBER_TOOL_NAME.to_owned(),
        description: "Persist an explicit user-requested preference or sourced fact. Use only when the user asks to remember something.".to_owned(),
        input_schema: remember_schema(),
    }
}

/// Declared effect classification for known first-party built-in tools.
#[must_use]
pub fn builtin_tool_effect(name: &str) -> Option<Effect> {
    match name {
        REMEMBER_TOOL_NAME
        | COMPUTER_CLICK_TOOL_NAME
        | COMPUTER_TYPE_TOOL_NAME
        | COMPUTER_KEY_TOOL_NAME => Some(Effect::Write),
        NATIVE_LIST_TARGETS_TOOL_NAME
        | NATIVE_OBSERVE_TOOL_NAME
        | COMPUTER_SNAPSHOT_TOOL_NAME
        | COMPUTER_READ_TOOL_NAME => Some(Effect::Read),
        NATIVE_PERFORM_ACTION_TOOL_NAME => Some(Effect::Execute),
        COMPUTER_NAVIGATE_TOOL_NAME => Some(Effect::Network),
        _ => None,
    }
}

/// Return `true` if `name` is one of the six first-party R487 browser computer tools.
#[must_use]
pub fn is_browser_tool_name(name: &str) -> bool {
    matches!(
        name,
        COMPUTER_NAVIGATE_TOOL_NAME
            | COMPUTER_SNAPSHOT_TOOL_NAME
            | COMPUTER_READ_TOOL_NAME
            | COMPUTER_CLICK_TOOL_NAME
            | COMPUTER_TYPE_TOOL_NAME
            | COMPUTER_KEY_TOOL_NAME
    )
}

/// Construct the canonical per-computer resource lock key (`computer:<computer_id>`).
pub fn browser_computer_resource_lock(
    computer_id: &ComputerId,
) -> Result<ResourceLockKey, ToolMetadataError> {
    ResourceLockKey::new(format!("computer:{}", computer_id.as_str()))
}

fn valid_browser_target(target: &str) -> bool {
    if target.is_empty()
        || target.len() > MAX_COMPUTER_TARGET_BYTES
        || target.chars().any(char::is_control)
    {
        return false;
    }
    let mut parts = target.split('/');
    let Some(computer_id) = parts.next() else {
        return false;
    };
    let Some(generation_str) = parts.next() else {
        return false;
    };
    let Some(tab_id) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || computer_id.is_empty() || tab_id.is_empty() {
        return false;
    }
    generation_str
        .parse::<u64>()
        .ok()
        .is_some_and(|generation| generation >= 1 && generation.to_string() == generation_str)
}

fn valid_browser_ref(element_ref: &str) -> bool {
    !element_ref.is_empty()
        && element_ref.len() <= MAX_COMPUTER_REF_BYTES
        && !element_ref.chars().any(char::is_control)
}

fn valid_browser_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= MAX_COMPUTER_CURSOR_BYTES
        && !cursor.chars().any(char::is_control)
}

fn raw_url_authority_contains_at(raw: &str) -> bool {
    let Some((_, rest)) = raw.split_once("://") else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..authority_end].contains('@')
}

/// Closed, validated arguments for `computer_navigate` (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputerNavigateArguments {
    url: Url,
    has_raw_authority_at: bool,
    target: Option<String>,
}

impl ComputerNavigateArguments {
    /// Parsed WHATWG absolute URL (serialized length `<= 2048` bytes).
    #[must_use]
    pub const fn url(&self) -> &Url {
        &self.url
    }

    /// Whether the raw URL authority contained `@` (catches empty userinfo like `http://@host/`).
    #[must_use]
    pub const fn has_raw_authority_at(&self) -> bool {
        self.has_raw_authority_at
    }

    /// Optional parsed `<computer_id>/<generation>/<tab_id>` target.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }
}

/// Closed, validated arguments for `computer_snapshot` (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputerSnapshotArguments {
    target: String,
    cursor: Option<String>,
}

impl ComputerSnapshotArguments {
    /// Required `<computer_id>/<generation>/<tab_id>` target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Optional pagination cursor.
    #[must_use]
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }
}

/// Closed, validated arguments for `computer_read` (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputerReadArguments {
    target: String,
    cursor: Option<String>,
}

impl ComputerReadArguments {
    /// Required `<computer_id>/<generation>/<tab_id>` target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Optional pagination cursor.
    #[must_use]
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }
}

/// Closed, validated arguments for `computer_click` (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputerClickArguments {
    target: String,
    element_ref: String,
}

impl ComputerClickArguments {
    /// Required `<computer_id>/<generation>/<tab_id>` target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Required element reference (`ref`).
    #[must_use]
    pub fn element_ref(&self) -> &str {
        &self.element_ref
    }
}

/// Closed, validated arguments for `computer_type` (`spec revision R487`).
///
/// `Debug` redacts `text` to its UTF-8 byte length.
#[derive(Clone, PartialEq, Eq)]
pub struct ComputerTypeArguments {
    target: String,
    element_ref: String,
    text: String,
    submit: bool,
}

impl core::fmt::Debug for ComputerTypeArguments {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ComputerTypeArguments")
            .field("target", &self.target)
            .field("element_ref", &self.element_ref)
            .field("text_bytes", &self.text.len())
            .field("submit", &self.submit)
            .finish()
    }
}

impl ComputerTypeArguments {
    /// Required `<computer_id>/<generation>/<tab_id>` target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Required element reference (`ref`).
    #[must_use]
    pub fn element_ref(&self) -> &str {
        &self.element_ref
    }

    /// UTF-8 text payload (`<= 8192` bytes; empty string permitted).
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether to press `Enter` after typing.
    #[must_use]
    pub const fn submit(&self) -> bool {
        self.submit
    }
}

/// Closed, validated arguments for `computer_key` (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputerKeyArguments {
    target: String,
    element_ref: String,
    key: BrowserKey,
}

impl ComputerKeyArguments {
    /// Required `<computer_id>/<generation>/<tab_id>` target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Required element reference (`ref`).
    #[must_use]
    pub fn element_ref(&self) -> &str {
        &self.element_ref
    }

    /// Closed browser key parsed once at the tool boundary.
    #[must_use]
    pub const fn key(&self) -> BrowserKey {
        self.key
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputerNavigateWire {
    url: String,
    #[serde(default)]
    target: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputerTargetCursorWire {
    target: String,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputerClickWire {
    target: String,
    #[serde(rename = "ref")]
    element_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputerTypeWire {
    target: String,
    #[serde(rename = "ref")]
    element_ref: String,
    text: String,
    submit: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputerKeyWire {
    target: String,
    #[serde(rename = "ref")]
    element_ref: String,
    key: String,
}

/// Parse closed arguments `{url, target?}` for `computer_navigate`.
pub fn parse_computer_navigate_arguments(
    value: &Value,
) -> Result<ComputerNavigateArguments, AppError> {
    let wire: ComputerNavigateWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    let has_raw_authority_at = raw_url_authority_contains_at(&wire.url);
    let parsed = Url::parse(&wire.url).map_err(|_| AppError::MalformedPayload { field: "url" })?;
    if parsed.as_str().len() > MAX_COMPUTER_NAVIGATE_URL_BYTES {
        return Err(AppError::MalformedPayload { field: "url" });
    }
    if matches!(parsed.scheme(), "http" | "https") && parsed.host().is_none() {
        return Err(AppError::MalformedPayload { field: "url" });
    }
    if let Some(target) = &wire.target
        && !valid_browser_target(target)
    {
        return Err(AppError::MalformedPayload { field: "target" });
    }
    Ok(ComputerNavigateArguments {
        url: parsed,
        has_raw_authority_at,
        target: wire.target,
    })
}

/// Parse closed arguments `{target, cursor?}` for `computer_snapshot`.
pub fn parse_computer_snapshot_arguments(
    value: &Value,
) -> Result<ComputerSnapshotArguments, AppError> {
    let wire: ComputerTargetCursorWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    if !valid_browser_target(&wire.target) {
        return Err(AppError::MalformedPayload { field: "target" });
    }
    if let Some(cursor) = &wire.cursor
        && !valid_browser_cursor(cursor)
    {
        return Err(AppError::MalformedPayload { field: "cursor" });
    }
    Ok(ComputerSnapshotArguments {
        target: wire.target,
        cursor: wire.cursor,
    })
}

/// Parse closed arguments `{target, cursor?}` for `computer_read`.
pub fn parse_computer_read_arguments(value: &Value) -> Result<ComputerReadArguments, AppError> {
    let wire: ComputerTargetCursorWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    if !valid_browser_target(&wire.target) {
        return Err(AppError::MalformedPayload { field: "target" });
    }
    if let Some(cursor) = &wire.cursor
        && !valid_browser_cursor(cursor)
    {
        return Err(AppError::MalformedPayload { field: "cursor" });
    }
    Ok(ComputerReadArguments {
        target: wire.target,
        cursor: wire.cursor,
    })
}

/// Parse closed arguments `{target, ref}` for `computer_click`.
pub fn parse_computer_click_arguments(value: &Value) -> Result<ComputerClickArguments, AppError> {
    let wire: ComputerClickWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    if !valid_browser_target(&wire.target) {
        return Err(AppError::MalformedPayload { field: "target" });
    }
    if !valid_browser_ref(&wire.element_ref) {
        return Err(AppError::MalformedPayload { field: "ref" });
    }
    Ok(ComputerClickArguments {
        target: wire.target,
        element_ref: wire.element_ref,
    })
}

/// Parse closed arguments `{target, ref, text, submit}` for `computer_type`.
pub fn parse_computer_type_arguments(value: &Value) -> Result<ComputerTypeArguments, AppError> {
    let wire: ComputerTypeWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    if !valid_browser_target(&wire.target) {
        return Err(AppError::MalformedPayload { field: "target" });
    }
    if !valid_browser_ref(&wire.element_ref) {
        return Err(AppError::MalformedPayload { field: "ref" });
    }
    if wire.text.len() > MAX_COMPUTER_TYPE_TEXT_BYTES {
        return Err(AppError::MalformedPayload { field: "text" });
    }
    Ok(ComputerTypeArguments {
        target: wire.target,
        element_ref: wire.element_ref,
        text: wire.text,
        submit: wire.submit,
    })
}

/// Parse closed arguments `{target, ref, key}` for `computer_key`.
pub fn parse_computer_key_arguments(value: &Value) -> Result<ComputerKeyArguments, AppError> {
    let wire: ComputerKeyWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    if !valid_browser_target(&wire.target) {
        return Err(AppError::MalformedPayload { field: "target" });
    }
    if !valid_browser_ref(&wire.element_ref) {
        return Err(AppError::MalformedPayload { field: "ref" });
    }
    let key =
        BrowserKey::parse_closed(&wire.key).ok_or(AppError::MalformedPayload { field: "key" })?;
    Ok(ComputerKeyArguments {
        target: wire.target,
        element_ref: wire.element_ref,
        key,
    })
}

/// Provider-visible definition for `computer_navigate` (`spec revision R487`).
#[must_use]
pub fn computer_navigate_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: COMPUTER_NAVIGATE_TOOL_NAME.to_owned(),
        description: "Navigate the thread's browser computer to an http or https URL.".to_owned(),
        input_schema: computer_navigate_schema(),
    }
}

/// Provider-visible definition for `computer_snapshot` (`spec revision R487`).
#[must_use]
pub fn computer_snapshot_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: COMPUTER_SNAPSHOT_TOOL_NAME.to_owned(),
        description: "Capture a paginated accessibility snapshot of the active browser document."
            .to_owned(),
        input_schema: computer_snapshot_schema(),
    }
}

/// Provider-visible definition for `computer_read` (`spec revision R487`).
#[must_use]
pub fn computer_read_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: COMPUTER_READ_TOOL_NAME.to_owned(),
        description: "Read paginated extracted text from the active browser document.".to_owned(),
        input_schema: computer_read_schema(),
    }
}

/// Provider-visible definition for `computer_click` (`spec revision R487`).
#[must_use]
pub fn computer_click_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: COMPUTER_CLICK_TOOL_NAME.to_owned(),
        description: "Scroll to and click a referenced element in the active browser document."
            .to_owned(),
        input_schema: computer_click_schema(),
    }
}

/// Provider-visible definition for `computer_type` (`spec revision R487`).
#[must_use]
pub fn computer_type_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: COMPUTER_TYPE_TOOL_NAME.to_owned(),
        description:
            "Focus a referenced element, type text into it, and optionally submit with Enter."
                .to_owned(),
        input_schema: computer_type_schema(),
    }
}

/// Provider-visible definition for `computer_key` (`spec revision R487`).
#[must_use]
pub fn computer_key_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: COMPUTER_KEY_TOOL_NAME.to_owned(),
        description:
            "Focus a referenced element and press one allowlisted navigation or editing key."
                .to_owned(),
        input_schema: computer_key_schema(),
    }
}

/// All six provider-visible browser computer tool definitions (`spec revision R487`).
#[must_use]
pub fn browser_provider_tools() -> [ProviderToolDefinition; 6] {
    [
        computer_navigate_provider_tool(),
        computer_snapshot_provider_tool(),
        computer_read_provider_tool(),
        computer_click_provider_tool(),
        computer_type_provider_tool(),
        computer_key_provider_tool(),
    ]
}

fn browser_tool_limits() -> ToolLimits {
    ToolLimits {
        max_input_bytes: 16 * 1024,
        max_output_bytes: 2 * 1024 * 1024,
        max_model_visible_bytes: 32 * 1024,
    }
}

fn build_browser_metadata(
    name: &'static str,
    schema: &Value,
    effect: Effect,
    idempotency: Idempotency,
    timeout: Duration,
) -> ToolMetadata {
    let schema_bytes = serde_json::to_vec(schema).expect("static browser tool schema serializes");
    ToolMetadata {
        name: ToolName::new(name).expect("static browser tool name is valid"),
        schema_hash: Sha256Digest::of(&schema_bytes),
        catalog_generation: CatalogGeneration::new(BUILTIN_TOOL_CATALOG_GENERATION),
        effect: EffectClassification::declared(effect),
        idempotency,
        parallel_safe: false,
        timeout,
        approval_class: ApprovalClass::NotRequired,
        sandbox: SandboxRequirement::Required,
        limits: browser_tool_limits(),
        resource_locks: Vec::new(),
    }
}

/// Authoritative pipeline metadata for `computer_navigate` (`spec revision R487`).
#[must_use]
pub fn computer_navigate_tool_metadata() -> ToolMetadata {
    build_browser_metadata(
        COMPUTER_NAVIGATE_TOOL_NAME,
        &computer_navigate_schema(),
        Effect::Network,
        Idempotency::NonIdempotent,
        Duration::from_secs(45),
    )
}

/// Authoritative pipeline metadata for `computer_snapshot` (`spec revision R487`).
#[must_use]
pub fn computer_snapshot_tool_metadata() -> ToolMetadata {
    build_browser_metadata(
        COMPUTER_SNAPSHOT_TOOL_NAME,
        &computer_snapshot_schema(),
        Effect::Read,
        Idempotency::Idempotent,
        Duration::from_secs(20),
    )
}

/// Authoritative pipeline metadata for `computer_read` (`spec revision R487`).
#[must_use]
pub fn computer_read_tool_metadata() -> ToolMetadata {
    build_browser_metadata(
        COMPUTER_READ_TOOL_NAME,
        &computer_read_schema(),
        Effect::Read,
        Idempotency::Idempotent,
        Duration::from_secs(20),
    )
}

/// Authoritative pipeline metadata for `computer_click` (`spec revision R487`).
#[must_use]
pub fn computer_click_tool_metadata() -> ToolMetadata {
    build_browser_metadata(
        COMPUTER_CLICK_TOOL_NAME,
        &computer_click_schema(),
        Effect::Write,
        Idempotency::NonIdempotent,
        Duration::from_secs(15),
    )
}

/// Authoritative pipeline metadata for `computer_type` (`spec revision R487`).
#[must_use]
pub fn computer_type_tool_metadata() -> ToolMetadata {
    build_browser_metadata(
        COMPUTER_TYPE_TOOL_NAME,
        &computer_type_schema(),
        Effect::Write,
        Idempotency::NonIdempotent,
        Duration::from_secs(15),
    )
}

/// Authoritative pipeline metadata for `computer_key` (`spec revision R487`).
#[must_use]
pub fn computer_key_tool_metadata() -> ToolMetadata {
    build_browser_metadata(
        COMPUTER_KEY_TOOL_NAME,
        &computer_key_schema(),
        Effect::Write,
        Idempotency::NonIdempotent,
        Duration::from_secs(15),
    )
}

/// All six authoritative pipeline metadata definitions for browser computer tools (`spec revision R487`).
#[must_use]
pub fn browser_tool_metadata() -> [ToolMetadata; 6] {
    [
        computer_navigate_tool_metadata(),
        computer_snapshot_tool_metadata(),
        computer_read_tool_metadata(),
        computer_click_tool_metadata(),
        computer_type_tool_metadata(),
        computer_key_tool_metadata(),
    ]
}

/// Look up static catalog metadata for one browser computer tool by name.
#[must_use]
pub fn browser_tool_metadata_by_name(name: &str) -> Option<ToolMetadata> {
    match name {
        COMPUTER_NAVIGATE_TOOL_NAME => Some(computer_navigate_tool_metadata()),
        COMPUTER_SNAPSHOT_TOOL_NAME => Some(computer_snapshot_tool_metadata()),
        COMPUTER_READ_TOOL_NAME => Some(computer_read_tool_metadata()),
        COMPUTER_CLICK_TOOL_NAME => Some(computer_click_tool_metadata()),
        COMPUTER_TYPE_TOOL_NAME => Some(computer_type_tool_metadata()),
        COMPUTER_KEY_TOOL_NAME => Some(computer_key_tool_metadata()),
        _ => None,
    }
}

/// Look up browser tool metadata bound to one concrete `computer:<computer_id>` resource lock.
pub fn browser_tool_metadata_for_computer(
    name: &str,
    computer_id: &ComputerId,
) -> Result<Option<ToolMetadata>, ToolMetadataError> {
    let Some(mut metadata) = browser_tool_metadata_by_name(name) else {
        return Ok(None);
    };
    metadata.resource_locks = vec![browser_computer_resource_lock(computer_id)?];
    Ok(Some(metadata))
}

/// Closed, model-supplied arguments for `native_observe`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeObserveArguments {
    target: String,
}

impl NativeObserveArguments {
    /// Authorized target handle supplied by the model.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }
}

/// Closed, model-supplied arguments for `native_perform_action`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePerformActionArguments {
    target: String,
    observation: u64,
    action: NativeToolAction,
}

impl NativePerformActionArguments {
    /// Authorized target handle supplied by the model.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Observation generation (`G1`) bound by the tool call.
    #[must_use]
    pub const fn observation(&self) -> u64 {
        self.observation
    }

    /// Closed allowlisted native action (`ax_press` or `insert_text`).
    #[must_use]
    pub const fn action(&self) -> &NativeToolAction {
        &self.action
    }

    /// Consume into `(target, observation, action)` without extra cloning.
    #[must_use]
    pub fn into_parts(self) -> (String, u64, NativeToolAction) {
        (self.target, self.observation, self.action)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeListTargetsWire {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NativeObserveWire {
    target: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum NativeActionWire {
    AxPress { element: u8 },
    InsertText { element: u8, text: String },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NativePerformActionWire {
    target: String,
    observation: u64,
    action: NativeActionWire,
}

fn valid_native_target_handle(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= MAX_NATIVE_TARGET_HANDLE_BYTES
        && !target.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

/// Parse closed empty arguments `{}` for `native_list_targets`.
pub fn parse_native_list_targets_arguments(value: &Value) -> Result<(), AppError> {
    let _wire: NativeListTargetsWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    Ok(())
}

/// Parse closed arguments `{target}` for `native_observe`.
pub fn parse_native_observe_arguments(value: &Value) -> Result<NativeObserveArguments, AppError> {
    let wire: NativeObserveWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    if !valid_native_target_handle(&wire.target) {
        return Err(AppError::MalformedPayload { field: "target" });
    }
    Ok(NativeObserveArguments {
        target: wire.target,
    })
}

/// Parse closed arguments `{target, observation, action}` for `native_perform_action`.
pub fn parse_native_perform_action_arguments(
    value: &Value,
) -> Result<NativePerformActionArguments, AppError> {
    let wire: NativePerformActionWire = serde_json::from_value(value.clone())
        .map_err(|_| AppError::MalformedPayload { field: "arguments" })?;
    if !valid_native_target_handle(&wire.target) {
        return Err(AppError::MalformedPayload { field: "target" });
    }
    let action = match wire.action {
        NativeActionWire::AxPress { element } => NativeToolAction::AxPress { element },
        NativeActionWire::InsertText { element, text } => {
            if text.is_empty() || text.len() > MAX_NATIVE_INSERT_TEXT_BYTES {
                return Err(AppError::MalformedPayload { field: "text" });
            }
            NativeToolAction::InsertText { element, text }
        }
    };
    Ok(NativePerformActionArguments {
        target: wire.target,
        observation: wire.observation,
        action,
    })
}

/// Provider-visible definition for `native_list_targets`.
#[must_use]
pub fn native_list_targets_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: NATIVE_LIST_TARGETS_TOOL_NAME.to_owned(),
        description: "List macOS native windows currently authorized for this thread.".to_owned(),
        input_schema: native_list_targets_schema(),
    }
}

/// Provider-visible definition for `native_observe`.
#[must_use]
pub fn native_observe_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: NATIVE_OBSERVE_TOOL_NAME.to_owned(),
        description: "Capture the accessibility projection of an authorized macOS native window."
            .to_owned(),
        input_schema: native_observe_schema(),
    }
}

/// Provider-visible definition for `native_perform_action`.
#[must_use]
pub fn native_perform_action_provider_tool() -> ProviderToolDefinition {
    ProviderToolDefinition {
        name: NATIVE_PERFORM_ACTION_TOOL_NAME.to_owned(),
        description:
            "Perform an allowlisted accessibility action (ax_press or insert_text) on an observed element in an authorized macOS native window."
                .to_owned(),
        input_schema: native_perform_action_schema(),
    }
}

/// All three provider-visible native accessibility tool definitions.
#[must_use]
pub fn native_provider_tools() -> [ProviderToolDefinition; 3] {
    [
        native_list_targets_provider_tool(),
        native_observe_provider_tool(),
        native_perform_action_provider_tool(),
    ]
}

/// Authoritative pipeline metadata for `native_list_targets` (`spec revision R491`).
#[must_use]
pub fn native_list_targets_tool_metadata() -> ToolMetadata {
    let schema = native_list_targets_schema();
    let schema_bytes =
        serde_json::to_vec(&schema).expect("static native_list_targets schema serializes");
    ToolMetadata {
        name: ToolName::new(NATIVE_LIST_TARGETS_TOOL_NAME)
            .expect("static native_list_targets tool name is valid"),
        schema_hash: Sha256Digest::of(&schema_bytes),
        catalog_generation: CatalogGeneration::new(BUILTIN_TOOL_CATALOG_GENERATION),
        effect: EffectClassification::declared(Effect::Read),
        idempotency: Idempotency::Idempotent,
        parallel_safe: false,
        timeout: Duration::from_secs(5),
        approval_class: ApprovalClass::NotRequired,
        sandbox: SandboxRequirement::None,
        limits: ToolLimits {
            max_input_bytes: 1024,
            max_output_bytes: 4 * 1024,
            max_model_visible_bytes: 4 * 1024,
        },
        resource_locks: Vec::new(),
    }
}

/// Authoritative pipeline metadata for `native_observe` (`spec revision R491`).
#[must_use]
pub fn native_observe_tool_metadata() -> ToolMetadata {
    let schema = native_observe_schema();
    let schema_bytes =
        serde_json::to_vec(&schema).expect("static native_observe schema serializes");
    ToolMetadata {
        name: ToolName::new(NATIVE_OBSERVE_TOOL_NAME)
            .expect("static native_observe tool name is valid"),
        schema_hash: Sha256Digest::of(&schema_bytes),
        catalog_generation: CatalogGeneration::new(BUILTIN_TOOL_CATALOG_GENERATION),
        effect: EffectClassification::declared(Effect::Read),
        idempotency: Idempotency::Idempotent,
        parallel_safe: false,
        timeout: Duration::from_secs(8),
        approval_class: ApprovalClass::NotRequired,
        sandbox: SandboxRequirement::None,
        limits: ToolLimits {
            max_input_bytes: 1024,
            max_output_bytes: MAX_NATIVE_OBSERVATION_OUTPUT_BYTES,
            max_model_visible_bytes: MAX_NATIVE_OBSERVATION_OUTPUT_BYTES,
        },
        resource_locks: Vec::new(),
    }
}

/// Authoritative pipeline metadata for `native_perform_action` (`spec revision R491`).
#[must_use]
pub fn native_perform_action_tool_metadata() -> ToolMetadata {
    let schema = native_perform_action_schema();
    let schema_bytes =
        serde_json::to_vec(&schema).expect("static native_perform_action schema serializes");
    ToolMetadata {
        name: ToolName::new(NATIVE_PERFORM_ACTION_TOOL_NAME)
            .expect("static native_perform_action tool name is valid"),
        schema_hash: Sha256Digest::of(&schema_bytes),
        catalog_generation: CatalogGeneration::new(BUILTIN_TOOL_CATALOG_GENERATION),
        effect: EffectClassification::declared(Effect::Execute),
        idempotency: Idempotency::NonIdempotent,
        parallel_safe: false,
        timeout: Duration::from_secs(15),
        approval_class: ApprovalClass::EveryCall,
        sandbox: SandboxRequirement::None,
        limits: ToolLimits {
            max_input_bytes: 8 * 1024,
            max_output_bytes: MAX_NATIVE_OBSERVATION_OUTPUT_BYTES,
            max_model_visible_bytes: MAX_NATIVE_OBSERVATION_OUTPUT_BYTES,
        },
        resource_locks: Vec::new(),
    }
}

/// All three authoritative pipeline metadata definitions for native accessibility tools.
#[must_use]
pub fn native_tool_metadata() -> [ToolMetadata; 3] {
    [
        native_list_targets_tool_metadata(),
        native_observe_tool_metadata(),
        native_perform_action_tool_metadata(),
    ]
}

/// Authoritative metadata consumed by the unique tool pipeline.
#[must_use]
pub fn remember_tool_metadata() -> ToolMetadata {
    let schema = remember_schema();
    let schema_bytes = serde_json::to_vec(&schema).expect("static remember schema serializes");
    ToolMetadata {
        name: ToolName::new(REMEMBER_TOOL_NAME).expect("static remember tool name is valid"),
        schema_hash: Sha256Digest::of(&schema_bytes),
        catalog_generation: CatalogGeneration::new(BUILTIN_TOOL_CATALOG_GENERATION),
        effect: EffectClassification::declared(Effect::Write),
        idempotency: Idempotency::NonIdempotent,
        parallel_safe: false,
        timeout: Duration::from_secs(5),
        approval_class: ApprovalClass::NotRequired,
        sandbox: SandboxRequirement::None,
        limits: ToolLimits {
            max_input_bytes: 70 * 1024,
            max_output_bytes: 1024,
            max_model_visible_bytes: 1024,
        },
        resource_locks: Vec::new(),
    }
}

/// Fully authoritative request presented to the remember-tool storage port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RememberToolMemoryRequest {
    deployment: DeploymentId,
    tenant: TenantId,
    actor: ActorId,
    auth_generation: AuthGeneration,
    run: RunId,
    bot: BotId,
    thread: ThreadId,
    call: ToolCallId,
    attempt: AttemptId,
    decision: PolicyDecisionId,
    capability: CapabilityId,
    args_hash: Sha256Digest,
    schema_hash: Sha256Digest,
    catalog_generation: CatalogGeneration,
    target: openmybot_domain::tool::approval::ApprovalTarget,
    arguments: RememberToolArguments,
}

impl RememberToolMemoryRequest {
    /// Derive every effect field from the redeemed execution envelope; model input cannot supply
    /// identities, authority, or an alternate body. Deployment comes from the host assembly.
    pub fn from_execution(
        deployment: DeploymentId,
        call: &crate::tool::ExecutableToolCall,
        proof: &openmybot_domain::tool::pipeline::RedeemedCapability,
    ) -> Result<Self, MemoryAdministrationError> {
        if call.metadata().name.as_str() != REMEMBER_TOOL_NAME || call.capability_id() != proof.id()
        {
            return Err(MemoryAdministrationError::Corrupt {
                field: "remember_binding",
            });
        }
        let arguments = parse_remember_tool_arguments(call.arguments().as_value())
            .map_err(|_| MemoryAdministrationError::InvalidInput { field: "arguments" })?;
        Ok(Self {
            deployment,
            tenant: call.tenant().clone(),
            actor: call.actor().actor().clone(),
            auth_generation: call.auth_generation(),
            run: call.run().clone(),
            bot: call.actor().bot().clone(),
            thread: call.thread().clone(),
            call: call.call_id().clone(),
            attempt: call.attempt_id().clone(),
            decision: call.decision_id().clone(),
            capability: proof.id().clone(),
            args_hash: call.arguments().canonical_hash(),
            schema_hash: call.metadata().schema_hash,
            catalog_generation: call.metadata().catalog_generation,
            target: call.target().clone(),
            arguments,
        })
    }

    /// Configured deployment.
    pub const fn deployment(&self) -> &DeploymentId {
        &self.deployment
    }
    /// Original tenant.
    pub const fn tenant(&self) -> &TenantId {
        &self.tenant
    }
    /// Original actor.
    pub const fn actor(&self) -> &ActorId {
        &self.actor
    }
    /// Generation of the original executable call.
    pub const fn auth_generation(&self) -> AuthGeneration {
        self.auth_generation
    }
    /// Original run.
    pub const fn run(&self) -> &RunId {
        &self.run
    }
    /// Original Bot.
    pub const fn bot(&self) -> &BotId {
        &self.bot
    }
    /// Original thread.
    pub const fn thread(&self) -> &ThreadId {
        &self.thread
    }
    /// Original tool call.
    pub const fn call(&self) -> &ToolCallId {
        &self.call
    }
    /// Original attempt.
    pub const fn attempt(&self) -> &AttemptId {
        &self.attempt
    }
    /// Original decision.
    pub const fn decision(&self) -> &PolicyDecisionId {
        &self.decision
    }
    /// Identity of the consumed capability.
    pub const fn capability(&self) -> &CapabilityId {
        &self.capability
    }
    /// Canonical body binding; not an exportable receipt field.
    pub const fn args_hash(&self) -> &Sha256Digest {
        &self.args_hash
    }
    /// Original catalog schema binding.
    pub const fn schema_hash(&self) -> &Sha256Digest {
        &self.schema_hash
    }
    /// Original catalog generation.
    pub const fn catalog_generation(&self) -> CatalogGeneration {
        self.catalog_generation
    }
    /// Original authoritative target scope.
    pub const fn target(&self) -> &openmybot_domain::tool::approval::ApprovalTarget {
        &self.target
    }
    /// Parsed original body.
    pub const fn arguments(&self) -> &RememberToolArguments {
        &self.arguments
    }
}

/// A same-transaction historical business commit, independent of current memory lifecycle state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedMemoryEffect {
    /// Internal business object originally created.
    pub memory_id: String,
    /// Immutable receipt identity; not returned to the model.
    pub receipt_id: String,
}

/// Storage boundary used only after the complete decision/attempt/capability pipeline.
#[async_trait]
pub trait RememberToolMemory: Send + Sync {
    /// Create one `origin=remember_tool` record and derive fact provenance from the active run.
    async fn remember_from_tool(
        &self,
        request: RememberToolMemoryRequest,
    ) -> Result<CommittedMemoryEffect, MemoryAdministrationError>;
}

fn remember_schema() -> Value {
    json!({
        "type":"object",
        "additionalProperties":false,
        "properties":{
            "memoryKind":{"type":"string","enum":["preference","fact"]},
            "scope":{"type":"string","enum":["user","bot","thread"]},
            "content":{"type":"string","minLength":1,"maxLength":65536},
            "tags":{
                "type":"array",
                "maxItems":32,
                "items":{"type":"string","minLength":1,"maxLength":64}
            },
            "sensitivity":{"type":"string","enum":["normal","sensitive"],"default":"normal"}
        },
        "required":["memoryKind","scope","content","tags","sensitivity"]
    })
}

fn native_list_targets_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {},
        "required": []
    })
}

fn native_observe_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_NATIVE_TARGET_HANDLE_BYTES
            }
        },
        "required": ["target"]
    })
}

fn native_perform_action_schema() -> Value {
    // OpenAI strict=true tool schemas support `anyOf` (never `oneOf`) with closed objects and
    // every property required in each union branch.
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_NATIVE_TARGET_HANDLE_BYTES
            },
            "observation": {
                "type": "integer",
                "minimum": 0
            },
            "action": {
                "anyOf": [
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "kind": { "type": "string", "enum": ["ax_press"] },
                            "element": { "type": "integer", "minimum": 0, "maximum": 255 }
                        },
                        "required": ["kind", "element"]
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "kind": { "type": "string", "enum": ["insert_text"] },
                            "element": { "type": "integer", "minimum": 0, "maximum": 255 },
                            "text": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_NATIVE_INSERT_TEXT_BYTES
                            }
                        },
                        "required": ["kind", "element", "text"]
                    }
                ]
            }
        },
        "required": ["target", "observation", "action"]
    })
}

fn computer_navigate_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "url": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_NAVIGATE_URL_BYTES
            },
            "target": {
                "type": ["string", "null"],
                "minLength": 1,
                "maxLength": MAX_COMPUTER_TARGET_BYTES
            }
        },
        "required": ["url", "target"]
    })
}

fn computer_snapshot_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_TARGET_BYTES
            },
            "cursor": {
                "type": ["string", "null"],
                "minLength": 1,
                "maxLength": MAX_COMPUTER_CURSOR_BYTES
            }
        },
        "required": ["target", "cursor"]
    })
}

fn computer_read_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_TARGET_BYTES
            },
            "cursor": {
                "type": ["string", "null"],
                "minLength": 1,
                "maxLength": MAX_COMPUTER_CURSOR_BYTES
            }
        },
        "required": ["target", "cursor"]
    })
}

fn computer_click_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_TARGET_BYTES
            },
            "ref": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_REF_BYTES
            }
        },
        "required": ["target", "ref"]
    })
}

fn computer_type_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_TARGET_BYTES
            },
            "ref": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_REF_BYTES
            },
            "text": {
                "type": "string",
                "maxLength": MAX_COMPUTER_TYPE_TEXT_BYTES
            },
            "submit": {
                "type": "boolean"
            }
        },
        "required": ["target", "ref", "text", "submit"]
    })
}

fn computer_key_schema() -> Value {
    let keys: Vec<&'static str> = BrowserKey::ALL.iter().map(|key| key.as_str()).collect();
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_TARGET_BYTES
            },
            "ref": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_COMPUTER_REF_BYTES
            },
            "key": {
                "type": "string",
                "enum": keys
            }
        },
        "required": ["target", "ref", "key"]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_schema_and_metadata_share_one_hash_and_closed_argument_shape() {
        let definition = remember_provider_tool();
        let metadata = remember_tool_metadata();
        assert_eq!(definition.name, REMEMBER_TOOL_NAME);
        assert_eq!(
            builtin_tool_effect(REMEMBER_TOOL_NAME),
            Some(metadata.effect.effect())
        );
        assert_eq!(builtin_tool_effect("unknown_tool"), None);
        assert_eq!(
            metadata.schema_hash,
            Sha256Digest::of(&serde_json::to_vec(&definition.input_schema).unwrap())
        );
        assert_eq!(
            definition.input_schema["required"]
                .as_array()
                .unwrap()
                .len(),
            definition.input_schema["properties"]
                .as_object()
                .unwrap()
                .len(),
            "OpenAI strict=true requires every property to be required"
        );
        let parsed = parse_remember_tool_arguments(&json!({
            "memoryKind":"preference",
            "scope":"user",
            "content":"tea",
            "tags":["drink","drink"],
            "sensitivity":"normal"
        }))
        .unwrap();
        assert_eq!(parsed.tags(), ["drink"]);
        assert_eq!(parsed.sensitivity(), MemorySensitivity::Normal);
        assert!(
            parse_remember_tool_arguments(&json!({
                "memoryKind":"preference",
                "scope":"user",
                "content":"tea",
                "tags":[],
                "sensitivity":"normal",
                "owner":"attacker"
            }))
            .is_err()
        );
    }

    #[test]
    fn native_tools_metadata_schemas_effects_and_closed_parsers_match_contract() {
        assert_eq!(BUILTIN_TOOL_CATALOG_GENERATION, 3);

        let defs = native_provider_tools();
        let metas = native_tool_metadata();
        assert_eq!(defs.len(), 3);
        assert_eq!(metas.len(), 3);

        for (def, meta) in defs.iter().zip(metas.iter()) {
            assert_eq!(def.name, meta.name.as_str());
            assert_eq!(
                builtin_tool_effect(&def.name),
                Some(meta.effect.effect()),
                "builtin_tool_effect must match metadata for {}",
                def.name
            );
            assert_eq!(
                meta.schema_hash,
                Sha256Digest::of(&serde_json::to_vec(&def.input_schema).unwrap())
            );
            assert_eq!(
                meta.catalog_generation,
                CatalogGeneration::new(BUILTIN_TOOL_CATALOG_GENERATION)
            );
            assert!(!meta.parallel_safe);
            assert_eq!(meta.sandbox, SandboxRequirement::None);
            assert!(meta.resource_locks.is_empty());
            assert_eq!(
                def.input_schema["required"].as_array().unwrap().len(),
                def.input_schema["properties"].as_object().unwrap().len()
            );
            assert_eq!(def.input_schema["additionalProperties"], Value::Bool(false));
        }

        // Exact metadata table values (R491 §10.7 item 12).
        assert_eq!(metas[0].name.as_str(), NATIVE_LIST_TARGETS_TOOL_NAME);
        assert_eq!(metas[0].effect.effect(), Effect::Read);
        assert_eq!(metas[0].idempotency, Idempotency::Idempotent);
        assert_eq!(metas[0].approval_class, ApprovalClass::NotRequired);
        assert_eq!(metas[0].timeout, Duration::from_secs(5));
        assert_eq!(metas[0].limits.max_input_bytes, 1024);
        assert_eq!(metas[0].limits.max_output_bytes, 4 * 1024);
        assert_eq!(metas[0].limits.max_model_visible_bytes, 4 * 1024);

        assert_eq!(metas[1].name.as_str(), NATIVE_OBSERVE_TOOL_NAME);
        assert_eq!(metas[1].effect.effect(), Effect::Read);
        assert_eq!(metas[1].idempotency, Idempotency::Idempotent);
        assert_eq!(metas[1].approval_class, ApprovalClass::NotRequired);
        assert_eq!(metas[1].timeout, Duration::from_secs(8));
        assert_eq!(metas[1].limits.max_input_bytes, 1024);
        assert_eq!(metas[1].limits.max_output_bytes, 64 * 1024);
        assert_eq!(metas[1].limits.max_model_visible_bytes, 64 * 1024);

        assert_eq!(metas[2].name.as_str(), NATIVE_PERFORM_ACTION_TOOL_NAME);
        assert_eq!(metas[2].effect.effect(), Effect::Execute);
        assert_eq!(metas[2].idempotency, Idempotency::NonIdempotent);
        assert_eq!(metas[2].approval_class, ApprovalClass::EveryCall);
        assert_eq!(metas[2].timeout, Duration::from_secs(15));
        assert_eq!(metas[2].limits.max_input_bytes, 8 * 1024);
        assert_eq!(metas[2].limits.max_output_bytes, 64 * 1024);
        assert_eq!(metas[2].limits.max_model_visible_bytes, 64 * 1024);

        // OpenAI strict=true union guardrail: `anyOf` only, never `oneOf`.
        let action_schema = &defs[2].input_schema["properties"]["action"];
        assert!(action_schema.get("oneOf").is_none());
        let branches = action_schema["anyOf"].as_array().unwrap();
        assert_eq!(branches.len(), 2);
        for branch in branches {
            assert_eq!(branch["additionalProperties"], Value::Bool(false));
            assert_eq!(
                branch["required"].as_array().unwrap().len(),
                branch["properties"].as_object().unwrap().len()
            );
        }

        // Closed parser checks.
        assert!(parse_native_list_targets_arguments(&json!({})).is_ok());
        assert!(parse_native_list_targets_arguments(&json!({"extra": 1})).is_err());

        assert_eq!(
            parse_native_observe_arguments(&json!({"target": "nt-1"}))
                .unwrap()
                .target(),
            "nt-1"
        );
        assert!(parse_native_observe_arguments(&json!({})).is_err());
        assert!(parse_native_observe_arguments(&json!({"target": ""})).is_err());
        assert!(parse_native_observe_arguments(&json!({"target": "nt-1", "extra": true})).is_err());

        let press = parse_native_perform_action_arguments(&json!({
            "target": "nt-1",
            "observation": 3,
            "action": { "kind": "ax_press", "element": 12 }
        }))
        .unwrap();
        assert_eq!(press.target(), "nt-1");
        assert_eq!(press.observation(), 3);
        assert_eq!(press.action(), &NativeToolAction::AxPress { element: 12 });

        let insert = parse_native_perform_action_arguments(&json!({
            "target": "nt-1",
            "observation": 4,
            "action": { "kind": "insert_text", "element": 255, "text": "hello" }
        }))
        .unwrap();
        assert_eq!(
            insert.action(),
            &NativeToolAction::InsertText {
                element: 255,
                text: "hello".to_owned()
            }
        );

        // Reject unsupported action kinds, out-of-range element, empty/oversized text, negative observation, unknown/missing fields.
        for bad in [
            json!({"target":"nt-1","observation":1,"action":{"kind":"mouse_click","element":1}}),
            json!({"target":"nt-1","observation":1,"action":{"kind":"key_down","element":1}}),
            json!({"target":"nt-1","observation":1,"action":{"kind":"ax_press","element":256}}),
            json!({"target":"nt-1","observation":1,"action":{"kind":"ax_press","element":-1}}),
            json!({"target":"nt-1","observation":-1,"action":{"kind":"ax_press","element":1}}),
            json!({"target":"nt-1","observation":1,"action":{"kind":"ax_press","element":1,"text":"extra"}}),
            json!({"target":"nt-1","observation":1,"action":{"kind":"insert_text","element":1,"text":""}}),
            json!({"target":"nt-1","observation":1,"action":{"kind":"insert_text","element":1,"text":"a".repeat(4097)}}),
            json!({"target":"nt-1","observation":1,"action":{"kind":"insert_text","element":1}}),
            json!({"target":"nt-1","observation":1,"action":{"kind":"ax_press","element":1},"extra":true}),
            json!({"target":"nt-1","action":{"kind":"ax_press","element":1}}),
        ] {
            assert!(
                parse_native_perform_action_arguments(&bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn browser_tools_metadata_schemas_resource_locks_and_closed_parsers_match_r487_contract() {
        let defs = browser_provider_tools();
        let metas = browser_tool_metadata();
        assert_eq!(defs.len(), 6);
        assert_eq!(metas.len(), 6);

        let expected = [
            (
                COMPUTER_NAVIGATE_TOOL_NAME,
                Effect::Network,
                Idempotency::NonIdempotent,
                45_u64,
            ),
            (
                COMPUTER_SNAPSHOT_TOOL_NAME,
                Effect::Read,
                Idempotency::Idempotent,
                20_u64,
            ),
            (
                COMPUTER_READ_TOOL_NAME,
                Effect::Read,
                Idempotency::Idempotent,
                20_u64,
            ),
            (
                COMPUTER_CLICK_TOOL_NAME,
                Effect::Write,
                Idempotency::NonIdempotent,
                15_u64,
            ),
            (
                COMPUTER_TYPE_TOOL_NAME,
                Effect::Write,
                Idempotency::NonIdempotent,
                15_u64,
            ),
            (
                COMPUTER_KEY_TOOL_NAME,
                Effect::Write,
                Idempotency::NonIdempotent,
                15_u64,
            ),
        ];

        let computer = ComputerId::new("comp-abc");
        for ((def, meta), (name, effect, idempotency, timeout_secs)) in
            defs.iter().zip(metas.iter()).zip(expected)
        {
            assert!(is_browser_tool_name(name));
            assert_eq!(def.name, name);
            assert_eq!(meta.name.as_str(), name);
            assert_eq!(builtin_tool_effect(name), Some(effect));
            assert_eq!(meta.effect.effect(), effect);
            assert_eq!(meta.idempotency, idempotency);
            assert_eq!(meta.approval_class, ApprovalClass::NotRequired);
            assert_eq!(meta.timeout, Duration::from_secs(timeout_secs));
            assert!(!meta.parallel_safe);
            assert_eq!(meta.sandbox, SandboxRequirement::Required);
            assert_eq!(meta.limits.max_input_bytes, 16 * 1024);
            assert_eq!(meta.limits.max_output_bytes, 2 * 1024 * 1024);
            assert_eq!(meta.limits.max_model_visible_bytes, 32 * 1024);
            assert_eq!(
                meta.schema_hash,
                Sha256Digest::of(&serde_json::to_vec(&def.input_schema).unwrap())
            );
            assert_eq!(
                meta.catalog_generation,
                CatalogGeneration::new(BUILTIN_TOOL_CATALOG_GENERATION)
            );
            assert_eq!(def.input_schema["additionalProperties"], Value::Bool(false));
            assert_eq!(
                def.input_schema["required"].as_array().unwrap().len(),
                def.input_schema["properties"].as_object().unwrap().len(),
                "OpenAI strict=true requires every property in required for {name}"
            );
            let locked = browser_tool_metadata_for_computer(name, &computer)
                .unwrap()
                .unwrap();
            assert_eq!(locked.resource_locks.len(), 1);
            assert_eq!(locked.resource_locks[0].as_str(), "computer:comp-abc");
        }

        // Navigate accepts omitted or null target, punycode URLs, and non-http absolute URLs
        // (left for fixed deny_scheme preflight), while rejecting relative/unparseable/>2048B URLs.
        let nav =
            parse_computer_navigate_arguments(&json!({"url": "https://例え.jp/path"})).unwrap();
        assert!(
            nav.url()
                .as_str()
                .starts_with("https://xn--r8jz45g.jp/path")
        );
        assert_eq!(nav.target(), None);
        assert!(!nav.has_raw_authority_at());

        let nav_null_target = parse_computer_navigate_arguments(&json!({
            "url": "http://@example.com/",
            "target": null
        }))
        .unwrap();
        assert!(nav_null_target.has_raw_authority_at());

        let nav_scheme = parse_computer_navigate_arguments(&json!({
            "url": "ftp://example.com/file",
            "target": "comp-1/2/tab-1"
        }))
        .unwrap();
        assert_eq!(nav_scheme.url().scheme(), "ftp");
        assert_eq!(nav_scheme.target(), Some("comp-1/2/tab-1"));

        let over_2048 = format!("https://example.com/{}", "a".repeat(2040));
        for bad_nav in [
            json!({"url": "/relative"}),
            json!({"url": "not a url"}),
            json!({"url": over_2048}),
            json!({"url": "https://example.com/", "target": "bad-target"}),
            json!({"url": "https://example.com/", "target": "comp/0/tab"}),
            json!({"url": "https://example.com/", "target": "comp/01/tab"}),
            json!({"url": "https://example.com/", "extra": 1}),
        ] {
            assert!(
                parse_computer_navigate_arguments(&bad_nav).is_err(),
                "expected navigate rejection for {bad_nav}"
            );
        }

        // Type allows empty text, rejects >8192 bytes, and redacts Debug.
        let empty_type = parse_computer_type_arguments(&json!({
            "target": "comp-1/1/tab-1",
            "ref": "e1",
            "text": "",
            "submit": true
        }))
        .unwrap();
        assert_eq!(empty_type.text(), "");
        assert!(empty_type.submit());
        let secret_type = parse_computer_type_arguments(&json!({
            "target": "comp-1/1/tab-1",
            "ref": "e1",
            "text": "top-secret-form-value",
            "submit": false
        }))
        .unwrap();
        let debug = format!("{secret_type:?}");
        assert!(!debug.contains("top-secret-form-value"));
        assert!(debug.contains("text_bytes: 21"));
        assert!(
            parse_computer_type_arguments(&json!({
                "target": "comp-1/1/tab-1",
                "ref": "e1",
                "text": "x".repeat(MAX_COMPUTER_TYPE_TEXT_BYTES + 1),
                "submit": false
            }))
            .is_err()
        );

        // Key parses closed 13-key set and rejects modifiers/lowercase.
        let key_args = parse_computer_key_arguments(&json!({
            "target": "comp-1/1/tab-1",
            "ref": "e9",
            "key": "Enter"
        }))
        .unwrap();
        assert_eq!(key_args.key(), BrowserKey::Enter);
        assert!(
            parse_computer_key_arguments(&json!({
                "target": "comp-1/1/tab-1",
                "ref": "e9",
                "key": "Control+Enter"
            }))
            .is_err()
        );
    }
}
