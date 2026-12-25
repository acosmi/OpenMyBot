//! Selected native USER saves and current metadata. A registration ACK is not a byte reader.
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use openmybot_contracts::{
    artifacts::{
        ArtifactGoneStatus, ArtifactMetadata, ArtifactRegistrationReceipt, ArtifactRetentionClass,
        ArtifactWorkspace, MAX_ARTIFACT_BYTES, SaveRunMessageTextArtifact,
        canonical_artifact_uuid_v7, is_valid_artifact_identity, is_valid_artifact_sha256,
    },
    command::ThreadRunAnchor,
    ids::{ActorId, thread::ThreadIdentity},
};

use super::ApiError;

const SAVE_PATH: &str = "/api/artifacts/save-run-message-text";
// All strings in this closed DTO are bounded identities, a fixed media type or an RFC3339 time.
// This also rejects an oversized response instead of presenting a partial metadata object.
const MAX_METADATA_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SaveError {
    NotSubmitted,
    /// Pre-commit 401 (`identity_sensitive_write_session_not_fresh`): nothing was committed;
    /// callers may keep the original `request_id` and ask for local confirmation.
    LocalConfirmationRequired,
    // Every other dispatched failure leaves the original operation unresolved.
    Unknown(ApiError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiptReadError {
    // A refused, absent, cancelled or timed-out observation is never NotSubmitted.
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MetadataError {
    Unauthorized,
    Forbidden,
    NotFound,
    Gone(ArtifactGoneStatus),
    Unavailable,
    InvalidResponse,
}

fn canonical_id(id: &str) -> bool {
    canonical_artifact_uuid_v7(id).as_deref() == Some(id)
}

fn valid_packet(input: &SaveRunMessageTextArtifact, actor: &ActorId) -> bool {
    canonical_id(&input.request_id)
        && ThreadIdentity::is_plausible(&input.source_thread_id)
        && is_valid_artifact_identity(input.source_run_id.as_str())
        && is_valid_artifact_identity(&input.source_message_id)
        && is_valid_artifact_identity(actor.as_str())
        && is_valid_artifact_sha256(&input.expected_sha256)
}

pub(crate) fn receipt_matches(
    receipt: &ArtifactRegistrationReceipt,
    input: &SaveRunMessageTextArtifact,
    actor: &ActorId,
) -> bool {
    valid_packet(input, actor)
        && canonical_id(&receipt.operation_id)
        && canonical_id(&receipt.artifact_id)
        && receipt.request_id == input.request_id
        && receipt.owner_actor_id == *actor
        && receipt.source_thread_id == input.source_thread_id
        && receipt.source_run_id == input.source_run_id
        && receipt.source_message_id == input.source_message_id
        && receipt.source_call_seq.is_none()
        && receipt.source_attempt_seq.is_none()
}

// Explicit null fields must be present. Serde's Option fallback alone also accepts missing keys.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserProvenance {
    source_call_seq: (),
    source_attempt_seq: (),
}

fn has_complete_user_provenance(body: &str) -> bool {
    let Ok(UserProvenance {
        source_call_seq: (),
        source_attempt_seq: (),
    }) = serde_json::from_str::<UserProvenance>(body)
    else {
        return false;
    };
    true
}

#[cfg(any(target_arch = "wasm32", test))]
fn decode_save(
    status: u16,
    no_store: bool,
    body: &str,
    input: &SaveRunMessageTextArtifact,
    actor: &ActorId,
) -> Result<ArtifactRegistrationReceipt, SaveError> {
    if status != 200 {
        return Err(
            if super::status_error_with_body(status, body) == ApiError::LocalConfirmationRequired {
                SaveError::LocalConfirmationRequired
            } else {
                SaveError::Unknown(super::status_error(status))
            },
        );
    }
    if !no_store || body.len() > MAX_METADATA_RESPONSE_BYTES || !has_complete_user_provenance(body)
    {
        return Err(SaveError::Unknown(ApiError::InvalidResponse));
    }
    let receipt: ArtifactRegistrationReceipt =
        serde_json::from_str(body).map_err(|_| SaveError::Unknown(ApiError::InvalidResponse))?;
    if !receipt_matches(&receipt, input, actor) {
        return Err(SaveError::Unknown(ApiError::InvalidResponse));
    }
    Ok(receipt)
}

#[cfg(any(target_arch = "wasm32", test))]
fn decode_save_receipt(
    status: u16,
    no_store: bool,
    body: &str,
    input: &SaveRunMessageTextArtifact,
    actor: &ActorId,
) -> Result<ArtifactRegistrationReceipt, ReceiptReadError> {
    // Same closed positive receipt as Save; no status is a negative commit proof.
    decode_save(status, no_store, body, input, actor).map_err(|_| ReceiptReadError::Unconfirmed)
}

fn save_receipt_path(
    input: &SaveRunMessageTextArtifact,
    actor: &ActorId,
) -> Result<String, ReceiptReadError> {
    if !valid_packet(input, actor) {
        return Err(ReceiptReadError::Unconfirmed);
    }
    Ok(format!("/api/artifacts/save-requests/{}", input.request_id))
}

#[cfg(target_arch = "wasm32")]
struct ReceiptWaitGuard {
    window: web_sys::Window,
    timer: i32,
    _callback: wasm_bindgen::closure::Closure<dyn FnMut()>,
    controller: wasm_bindgen::JsValue,
    abort: js_sys::Function,
    abort_pending: bool,
    deadline_resolve: js_sys::Function,
}

#[cfg(target_arch = "wasm32")]
impl Drop for ReceiptWaitGuard {
    fn drop(&mut self) {
        self.window.clear_timeout_with_handle(self.timer);
        // Release the losing deadline future on success and owner cancellation as well.
        let _ = self
            .deadline_resolve
            .call0(&wasm_bindgen::JsValue::UNDEFINED);
        if self.abort_pending {
            let _ = self.abort.call0(&self.controller);
        }
    }
}

/// Explicit read of the original request. Never POST, replay, mint or replace a locator.
pub(crate) async fn save_receipt(
    input: &SaveRunMessageTextArtifact,
    actor: &ActorId,
) -> Result<ArtifactRegistrationReceipt, ReceiptReadError> {
    let path = save_receipt_path(input, actor)?;
    #[cfg(target_arch = "wasm32")]
    {
        use futures_util::future::{Either, select};
        use wasm_bindgen::{JsCast, JsValue, closure::Closure};

        use super::request::Request;

        let unconfirmed = |_| ReceiptReadError::Unconfirmed;
        let constructor = js_sys::Reflect::get(&js_sys::global(), &"AbortController".into())
            .map_err(unconfirmed)?
            .dyn_into::<js_sys::Function>()
            .map_err(unconfirmed)?;
        let controller: JsValue =
            js_sys::Reflect::construct(&constructor, &js_sys::Array::new()).map_err(unconfirmed)?;
        let signal = js_sys::Reflect::get(&controller, &"signal".into()).map_err(unconfirmed)?;
        let abort = js_sys::Reflect::get(&controller, &"abort".into())
            .map_err(unconfirmed)?
            .dyn_into::<js_sys::Function>()
            .map_err(unconfirmed)?;
        let window = web_sys::window().ok_or(ReceiptReadError::Unconfirmed)?;
        let mut timer = None;
        let mut callback = None;
        let mut deadline_resolve = None;
        let deadline = js_sys::Promise::new(&mut |resolve, _| {
            deadline_resolve = Some(resolve.clone());
            let ready = Closure::wrap(Box::new(move || {
                let _ = resolve.call0(&JsValue::UNDEFINED);
            }) as Box<dyn FnMut()>);
            timer = window
                .set_timeout_with_callback_and_timeout_and_arguments_0(
                    ready.as_ref().unchecked_ref(),
                    15_000,
                )
                .ok();
            callback = Some(ready);
        });
        let mut guard = ReceiptWaitGuard {
            window,
            timer: timer.ok_or(ReceiptReadError::Unconfirmed)?,
            _callback: callback.ok_or(ReceiptReadError::Unconfirmed)?,
            controller,
            abort,
            abort_pending: true,
            deadline_resolve: deadline_resolve.ok_or(ReceiptReadError::Unconfirmed)?,
        };
        let body_finished = std::cell::Cell::new(false);
        let read = Box::pin(async {
            // Shared SameOrigin/NoStore/redirect-error builder, empty body and query.
            let response =
                Request::send(Request::get(&path).abort_signal(Some(signal.unchecked_ref())))
                    .await
                    .map_err(|_| ReceiptReadError::Unconfirmed)?;
            let status = response.status();
            if status != 200 {
                return Err(ReceiptReadError::Unconfirmed);
            }
            let no_store = has_no_store(&response);
            let text = response
                .text()
                .await
                .map_err(|_| ReceiptReadError::Unconfirmed)?;
            body_finished.set(true);
            let body = zeroize::Zeroizing::new(text);
            decode_save_receipt(status, no_store, &body, input, actor)
        });
        let timeout = Box::pin(wasm_bindgen_futures::JsFuture::from(deadline));
        match select(read, timeout).await {
            Either::Left((result, _)) => {
                guard.abort_pending = !body_finished.get();
                result
            }
            Either::Right(_) => Err(ReceiptReadError::Unconfirmed),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = path;
        Err(ReceiptReadError::Unconfirmed)
    }
}

fn metadata_matches(
    metadata: &ArtifactMetadata,
    receipt: &ArtifactRegistrationReceipt,
    actor: &ActorId,
    anchor: &ThreadRunAnchor,
) -> bool {
    let record = match metadata {
        ArtifactMetadata::Available(record) | ArtifactMetadata::FailedPartial(record) => record,
        ArtifactMetadata::Deleted(_) | ArtifactMetadata::Expired(_) => return false,
    };
    let workspace_matches = match (&record.workspace, anchor) {
        (ArtifactWorkspace::Channel { id }, ThreadRunAnchor::Channel { channel_id }) => {
            id == channel_id.as_str()
        }
        (ArtifactWorkspace::Thread { id }, ThreadRunAnchor::DirectBot) => {
            id == record.source_thread_id.as_str()
        }
        _ => false,
    };
    record.artifact_id == receipt.artifact_id
        && canonical_id(&record.artifact_id)
        && receipt.owner_actor_id == *actor
        && record.owner_actor_id == *actor
        && record.source_thread_id == receipt.source_thread_id
        && record.source_run_id == receipt.source_run_id
        && is_valid_artifact_identity(record.deployment_id.as_str())
        && is_valid_artifact_identity(record.tenant_id.as_str())
        && is_valid_artifact_identity(&record.dataset_id)
        && is_valid_artifact_identity(record.owner_actor_id.as_str())
        && workspace_matches
        && record.source_call_seq.is_none()
        && record.source_attempt_seq.is_none()
        && record.media_type == "text/plain; charset=utf-8"
        && record.byte_length <= MAX_ARTIFACT_BYTES
        && is_valid_artifact_sha256(&record.sha256)
        && record.retention_class == ArtifactRetentionClass::ExplicitSaved
        && record.saved_by.as_ref() == Some(actor)
        && record.saved_at.is_some()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GoneReply {
    code: String,
    status: ArtifactGoneStatus,
}

#[inline(never)]
fn parse_artifact_metadata_json(body: &str) -> Result<ArtifactMetadata, MetadataError> {
    serde_json::from_str::<ArtifactMetadata>(body).map_err(|_| MetadataError::InvalidResponse)
}

fn decode_metadata(
    status: u16,
    no_store: bool,
    body: &str,
    receipt: &ArtifactRegistrationReceipt,
    actor: &ActorId,
    anchor: &ThreadRunAnchor,
) -> Result<ArtifactMetadata, MetadataError> {
    if body.len() > MAX_METADATA_RESPONSE_BYTES || !no_store {
        return Err(MetadataError::InvalidResponse);
    }
    match status {
        200 => {
            if !has_complete_user_provenance(body) {
                return Err(MetadataError::InvalidResponse);
            }
            let metadata = parse_artifact_metadata_json(body)?;
            if !metadata_matches(&metadata, receipt, actor, anchor) {
                return Err(MetadataError::InvalidResponse);
            }
            Ok(metadata)
        }
        410 => {
            let gone = serde_json::from_str::<GoneReply>(body)
                .map_err(|_| MetadataError::InvalidResponse)?;
            if gone.code != "artifact_gone" {
                return Err(MetadataError::InvalidResponse);
            }
            Err(MetadataError::Gone(gone.status))
        }
        401 => Err(MetadataError::Unauthorized),
        403 => Err(MetadataError::Forbidden),
        404 => Err(MetadataError::NotFound),
        503 => Err(MetadataError::Unavailable),
        _ => Err(MetadataError::InvalidResponse),
    }
}

fn metadata_path(id: &str) -> Result<String, MetadataError> {
    if !canonical_id(id) {
        return Err(MetadataError::InvalidResponse);
    }
    // A canonical UUIDv7 needs no path/query encoding or renderer-supplied URL.
    Ok(format!("/api/artifacts/{id}"))
}

#[cfg(target_arch = "wasm32")]
fn has_no_store(response: &gloo_net::http::Response) -> bool {
    response
        .headers()
        .get("Cache-Control")
        .is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("no-store"))
        })
}

pub(crate) async fn save(
    input: &SaveRunMessageTextArtifact,
    actor: &ActorId,
) -> Result<ArtifactRegistrationReceipt, SaveError> {
    if !valid_packet(input, actor) {
        return Err(SaveError::NotSubmitted);
    }
    #[cfg(target_arch = "wasm32")]
    {
        use super::request::Request;
        let request = super::secret_json(Request::post(SAVE_PATH), input)
            .map_err(|_| SaveError::NotSubmitted)?;
        // No branch after this boundary turns a dispatched result into NotSubmitted.
        let response = Request::send(request).await.map_err(SaveError::Unknown)?;
        let status = response.status();
        let no_store = has_no_store(&response);
        if status != 200 {
            let error = super::response_error(&response).await;
            return Err(if error == ApiError::LocalConfirmationRequired {
                SaveError::LocalConfirmationRequired
            } else {
                SaveError::Unknown(error)
            });
        }
        let body = zeroize::Zeroizing::new(
            response
                .text()
                .await
                .map_err(|_| SaveError::Unknown(ApiError::InvalidResponse))?,
        );
        decode_save(status, no_store, &body, input, actor)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err(SaveError::NotSubmitted)
    }
}

pub(crate) async fn metadata(
    receipt: &ArtifactRegistrationReceipt,
    actor: &ActorId,
    anchor: &ThreadRunAnchor,
) -> Result<ArtifactMetadata, MetadataError> {
    let path = metadata_path(&receipt.artifact_id)?;
    if receipt.owner_actor_id != *actor {
        return Err(MetadataError::InvalidResponse);
    }
    #[cfg(target_arch = "wasm32")]
    {
        use super::request::Request;
        // Intentionally no body or query; the one request builder retains SameOrigin/NoStore.
        let response = Request::send(Request::get(&path))
            .await
            .map_err(|_| MetadataError::Unavailable)?;
        let status = response.status();
        let no_store = has_no_store(&response);
        let body = zeroize::Zeroizing::new(
            response
                .text()
                .await
                .map_err(|_| MetadataError::InvalidResponse)?,
        );
        decode_metadata(status, no_store, &body, receipt, actor, anchor)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (path, anchor);
        Err(MetadataError::Unavailable)
    }
}

/// Preview text cap (256 KiB): full object SHA-256 is still streamed to EOF while only this
/// bounded UTF-8 prefix is kept in WASM memory for read-only preview.
pub(crate) const MAX_PREVIEW_TEXT_BYTES: usize =
    openmybot_contracts::artifacts::MAX_ARTIFACT_TEXT_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArtifactReadMode {
    PreviewText { max_bytes: usize },
    FullBytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ArtifactReadOutput {
    PreviewText { text: String, truncated: bool },
    FullChunks(Vec<Vec<u8>>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArtifactReadError {
    Unauthorized,
    Forbidden,
    NotFound,
    Gone(ArtifactGoneStatus),
    Unavailable,
    QuotaExceeded,
    IntegrityMismatch,
    InvalidResponse,
    Network,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArtifactDeleteError {
    LocalConfirmationRequired,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    Unavailable,
    InvalidResponse,
    Network,
}

/// Match essential media type before `;` case-insensitively (`text/*` or `application/json`).
pub(crate) fn is_previewable_text_media_type(media_type: &str) -> bool {
    let essence = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    essence.starts_with("text/") || essence == "application/json"
}

pub(crate) fn source_run_artifacts_path(
    thread_id: &openmybot_contracts::ids::ThreadId,
    run_id: &openmybot_contracts::ids::RunId,
) -> Result<String, ApiError> {
    if !ThreadIdentity::is_plausible(thread_id) || !is_valid_artifact_identity(run_id.as_str()) {
        return Err(ApiError::NotSubmitted);
    }
    Ok(format!(
        "/api/artifacts/source-runs/{}/{}",
        super::encode_url_component(thread_id.as_str()),
        super::encode_url_component(run_id.as_str()),
    ))
}

#[cfg(any(target_arch = "wasm32", test))]
#[inline(never)]
fn decode_source_run_artifacts(
    status: u16,
    no_store: bool,
    body: &str,
    expected_thread: &openmybot_contracts::ids::ThreadId,
    expected_run: &openmybot_contracts::ids::RunId,
) -> Result<Vec<String>, ApiError> {
    use openmybot_contracts::artifacts::{MAX_RUN_ARTIFACTS, SourceRunArtifactIds};

    if status != 200 {
        return Err(super::status_error(status));
    }
    if !no_store || body.len() > MAX_METADATA_RESPONSE_BYTES {
        return Err(ApiError::InvalidResponse);
    }
    let page = serde_json::from_str::<SourceRunArtifactIds>(body)
        .map_err(|_| ApiError::InvalidResponse)?;
    if page.source_thread_id != *expected_thread
        || page.source_run_id != *expected_run
        || page.artifact_ids.len() > MAX_RUN_ARTIFACTS as usize
    {
        return Err(ApiError::InvalidResponse);
    }
    let mut previous: Option<&str> = None;
    for id in &page.artifact_ids {
        if !canonical_id(id) || previous.is_some_and(|prev| prev >= id.as_str()) {
            return Err(ApiError::InvalidResponse);
        }
        previous = Some(id.as_str());
    }
    Ok(page.artifact_ids)
}

/// List bounded artifact IDs materialized from one observed `(thread_id, run_id)`.
#[inline(never)]
pub(crate) fn list_source_run_artifacts(
    thread_id: openmybot_contracts::ids::ThreadId,
    run_id: openmybot_contracts::ids::RunId,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<String>, ApiError>>>> {
    Box::pin(async move {
        let path = source_run_artifacts_path(&thread_id, &run_id)?;
        #[cfg(target_arch = "wasm32")]
        {
            use super::request::{Request, read_body};
            let response = Request::send(Request::get(&path)).await?;
            let status = response.status();
            let no_store = has_no_store(&response);
            if status != 200 {
                return Err(super::status_error(status));
            }
            let body = read_body(&response).await?;
            decode_source_run_artifacts(status, no_store, &body, &thread_id, &run_id)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = path;
            Err(ApiError::Unavailable)
        }
    })
}

fn run_artifact_record_matches(
    record: &openmybot_contracts::artifacts::ArtifactRecordMetadata,
    expected_id: &str,
    expected_thread: &openmybot_contracts::ids::ThreadId,
    expected_run: &openmybot_contracts::ids::RunId,
) -> bool {
    let retention_valid = match record.retention_class {
        ArtifactRetentionClass::ExplicitSaved => {
            record.saved_by.is_some() && record.saved_at.is_some()
        }
        ArtifactRetentionClass::RunOutput => record.saved_by.is_none() && record.saved_at.is_none(),
    };
    canonical_id(&record.artifact_id)
        && record.artifact_id == expected_id
        && record.source_thread_id == *expected_thread
        && record.source_run_id == *expected_run
        && is_valid_artifact_identity(record.deployment_id.as_str())
        && is_valid_artifact_identity(record.tenant_id.as_str())
        && is_valid_artifact_identity(&record.dataset_id)
        && is_valid_artifact_identity(record.owner_actor_id.as_str())
        && !record.media_type.trim().is_empty()
        && record.media_type.len() <= 256
        && record.byte_length <= MAX_ARTIFACT_BYTES
        && is_valid_artifact_sha256(&record.sha256)
        && record.source_call_seq.is_some() == record.source_attempt_seq.is_some()
        && retention_valid
}

#[inline(never)]
fn decode_run_artifact_metadata(
    status: u16,
    no_store: bool,
    body: &str,
    expected_id: &str,
    expected_thread: &openmybot_contracts::ids::ThreadId,
    expected_run: &openmybot_contracts::ids::RunId,
) -> Result<ArtifactMetadata, MetadataError> {
    if !no_store || body.len() > MAX_METADATA_RESPONSE_BYTES {
        return Err(MetadataError::InvalidResponse);
    }
    match status {
        200 => {
            let metadata = parse_artifact_metadata_json(body)?;
            let record = match &metadata {
                ArtifactMetadata::Available(record) | ArtifactMetadata::FailedPartial(record) => {
                    record
                }
                ArtifactMetadata::Deleted(_) | ArtifactMetadata::Expired(_) => {
                    return Err(MetadataError::InvalidResponse);
                }
            };
            if !run_artifact_record_matches(record, expected_id, expected_thread, expected_run) {
                return Err(MetadataError::InvalidResponse);
            }
            Ok(metadata)
        }
        410 => {
            let gone = serde_json::from_str::<GoneReply>(body)
                .map_err(|_| MetadataError::InvalidResponse)?;
            if gone.code != "artifact_gone" {
                return Err(MetadataError::InvalidResponse);
            }
            Err(MetadataError::Gone(gone.status))
        }
        401 => Err(MetadataError::Unauthorized),
        403 => Err(MetadataError::Forbidden),
        404 => Err(MetadataError::NotFound),
        503 => Err(MetadataError::Unavailable),
        _ => Err(MetadataError::InvalidResponse),
    }
}

/// Read general run artifact metadata (`Available`, `FailedPartial`, or `410` tombstone) for any
/// retention class, media type, or visible creator without altering the R424 user-save verifier.
#[inline(never)]
pub(crate) fn get_run_artifact_metadata(
    artifact_id: String,
    expected_thread: openmybot_contracts::ids::ThreadId,
    expected_run: openmybot_contracts::ids::RunId,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ArtifactMetadata, MetadataError>>>> {
    Box::pin(async move {
        let path = metadata_path(&artifact_id)?;
        #[cfg(target_arch = "wasm32")]
        {
            use super::request::Request;
            let response = Request::send(Request::get(&path))
                .await
                .map_err(|_| MetadataError::Unavailable)?;
            let status = response.status();
            let no_store = has_no_store(&response);
            let body = zeroize::Zeroizing::new(
                response
                    .text()
                    .await
                    .map_err(|_| MetadataError::InvalidResponse)?,
            );
            decode_run_artifact_metadata(
                status,
                no_store,
                &body,
                &artifact_id,
                &expected_thread,
                &expected_run,
            )
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (path, expected_thread, expected_run);
            Err(MetadataError::Unavailable)
        }
    })
}

fn artifact_read_handle_path(handle_id: &str, suffix: &str) -> Result<String, ArtifactReadError> {
    if !openmybot_contracts::artifact_read_protocol::is_canonical_artifact_read_handle(handle_id) {
        return Err(ArtifactReadError::InvalidResponse);
    }
    Ok(format!("/api/artifact-reads/{handle_id}{suffix}"))
}

#[inline(never)]
fn validate_chunk_headers(
    handle: Option<&str>,
    sequence: Option<&str>,
    length: Option<&str>,
    eof: Option<&str>,
    expected_handle: &str,
    expected_sequence: u32,
    actual_bytes_len: usize,
) -> Result<(usize, bool), ArtifactReadError> {
    if handle != Some(expected_handle) {
        return Err(ArtifactReadError::InvalidResponse);
    }
    let parsed_sequence = sequence
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(ArtifactReadError::InvalidResponse)?;
    if parsed_sequence != expected_sequence {
        return Err(ArtifactReadError::InvalidResponse);
    }
    let parsed_length = length
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or(ArtifactReadError::InvalidResponse)?;
    if parsed_length > openmybot_contracts::artifacts::MAX_ARTIFACT_READ_CHUNK_BYTES
        || parsed_length != actual_bytes_len
    {
        return Err(ArtifactReadError::InvalidResponse);
    }
    let parsed_eof = match eof {
        Some("true") => true,
        Some("false") => false,
        _ => return Err(ArtifactReadError::InvalidResponse),
    };
    if parsed_eof != (parsed_length == 0) {
        return Err(ArtifactReadError::InvalidResponse);
    }
    Ok((parsed_length, parsed_eof))
}

struct StreamReadAccumulator {
    hasher: sha2::Sha256,
    total_bytes: u64,
    expected_len: u64,
    mode: ArtifactReadMode,
    preview_buf: Vec<u8>,
    truncated: bool,
    chunks: Vec<Vec<u8>>,
}

impl StreamReadAccumulator {
    fn new(expected_len: u64, mode: ArtifactReadMode) -> Self {
        Self {
            hasher: <sha2::Sha256 as sha2::Digest>::new(),
            total_bytes: 0,
            expected_len,
            mode,
            preview_buf: Vec::new(),
            truncated: false,
            chunks: Vec::new(),
        }
    }

    fn push_chunk(&mut self, bytes: Vec<u8>) -> Result<(), ArtifactReadError> {
        use sha2::Digest as _;
        let next_total = self
            .total_bytes
            .checked_add(bytes.len() as u64)
            .ok_or(ArtifactReadError::IntegrityMismatch)?;
        if next_total > self.expected_len {
            return Err(ArtifactReadError::IntegrityMismatch);
        }
        self.hasher.update(&bytes);
        self.total_bytes = next_total;
        match self.mode {
            ArtifactReadMode::PreviewText { max_bytes } => {
                let remaining = max_bytes.saturating_sub(self.preview_buf.len());
                if remaining > 0 {
                    let take = bytes.len().min(remaining);
                    self.preview_buf.extend_from_slice(&bytes[..take]);
                }
                if bytes.len() > remaining {
                    self.truncated = true;
                }
            }
            ArtifactReadMode::FullBytes => {
                if !bytes.is_empty() {
                    self.chunks.push(bytes);
                }
            }
        }
        Ok(())
    }

    fn finalize(self, expected_sha256: &str) -> Result<ArtifactReadOutput, ArtifactReadError> {
        use sha2::Digest as _;
        if self.total_bytes != self.expected_len {
            return Err(ArtifactReadError::IntegrityMismatch);
        }
        let actual_sha256 = format!("{:x}", self.hasher.finalize());
        if actual_sha256 != expected_sha256 {
            return Err(ArtifactReadError::IntegrityMismatch);
        }
        match self.mode {
            ArtifactReadMode::PreviewText { .. } => Ok(ArtifactReadOutput::PreviewText {
                text: utf8_preview_from_bounded_bytes(&self.preview_buf, self.truncated),
                truncated: self.truncated,
            }),
            ArtifactReadMode::FullBytes => Ok(ArtifactReadOutput::FullChunks(self.chunks)),
        }
    }
}

/// Convert a bounded preview buffer to valid UTF-8, trimming an incomplete trailing multi-byte
/// UTF-8 sequence when truncated at the byte cap.
fn utf8_preview_from_bounded_bytes(bytes: &[u8], truncated: bool) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(error) if truncated && error.error_len().is_none() => {
            std::str::from_utf8(&bytes[..error.valid_up_to()])
                .unwrap_or_default()
                .to_owned()
        }
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

#[cfg(target_arch = "wasm32")]
struct ReaderCloseGuard {
    handle_id: Option<String>,
}

#[cfg(target_arch = "wasm32")]
impl Drop for ReaderCloseGuard {
    fn drop(&mut self) {
        if let Some(handle_id) = self.handle_id.take() {
            leptos::task::spawn_local(async move {
                let _ = close_artifact_read(handle_id).await;
            });
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn close_artifact_read(
    handle_id: String,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ArtifactReadError>>>> {
    Box::pin(async move {
        let path = artifact_read_handle_path(&handle_id, "")?;
        let _ = super::request::Request::send(super::request::Request::delete(&path)).await;
        Ok(())
    })
}

fn map_read_status_error(status: u16, body: &str) -> ArtifactReadError {
    match status {
        401 => ArtifactReadError::Unauthorized,
        403 => ArtifactReadError::Forbidden,
        404 => ArtifactReadError::NotFound,
        410 => serde_json::from_str::<GoneReply>(body)
            .ok()
            .filter(|gone| gone.code == "artifact_gone")
            .map_or(ArtifactReadError::InvalidResponse, |gone| {
                ArtifactReadError::Gone(gone.status)
            }),
        429 => ArtifactReadError::QuotaExceeded,
        503 => ArtifactReadError::Unavailable,
        _ => ArtifactReadError::InvalidResponse,
    }
}

/// Stream an artifact sequentially through `/api/artifact-reads`, verifying every chunk header,
/// total byte length, and full-object SHA-256 before returning preview text or download chunks.
#[inline(never)]
pub(crate) fn read_artifact_verified(
    artifact_id: String,
    mode: ArtifactReadMode,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<ArtifactReadOutput, ArtifactReadError>>>,
> {
    Box::pin(async move {
        if !canonical_id(&artifact_id) {
            return Err(ArtifactReadError::InvalidResponse);
        }
        #[cfg(target_arch = "wasm32")]
        {
            use super::request::{Request, read_body};
            use openmybot_contracts::artifact_read_protocol::{
                ArtifactReadAcknowledged, ArtifactReadOpened, OpenArtifactRead,
                is_canonical_artifact_read_handle,
            };

            #[derive(serde::Serialize)]
            struct SequenceBody {
                sequence: u32,
            }

            let open_req = Request::post("/api/artifact-reads")
                .json(&OpenArtifactRead {
                    artifact_id: artifact_id.clone(),
                })
                .map_err(|_| ArtifactReadError::InvalidResponse)?;
            let open_resp = Request::send(open_req)
                .await
                .map_err(|_| ArtifactReadError::Network)?;
            let open_status = open_resp.status();
            let open_no_store = has_no_store(&open_resp);
            let open_body = read_body(&open_resp)
                .await
                .map_err(|_| ArtifactReadError::InvalidResponse)?;
            if open_status != 200 {
                return Err(map_read_status_error(open_status, &open_body));
            }
            if !open_no_store || open_body.len() > MAX_METADATA_RESPONSE_BYTES {
                return Err(ArtifactReadError::InvalidResponse);
            }
            let opened = serde_json::from_str::<ArtifactReadOpened>(&open_body)
                .map_err(|_| ArtifactReadError::InvalidResponse)?;
            if !is_canonical_artifact_read_handle(&opened.handle_id)
                || opened.artifact_id != artifact_id
                || !is_valid_artifact_sha256(&opened.sha256)
                || opened.byte_length > MAX_ARTIFACT_BYTES
            {
                return Err(ArtifactReadError::InvalidResponse);
            }

            let mut guard = ReaderCloseGuard {
                handle_id: Some(opened.handle_id.clone()),
            };
            let next_path = artifact_read_handle_path(&opened.handle_id, "/next")?;
            let ack_path = artifact_read_handle_path(&opened.handle_id, "/ack")?;
            let mut acc = StreamReadAccumulator::new(opened.byte_length, mode);
            let mut sequence = 0_u32;

            loop {
                let next_req = Request::post(&next_path)
                    .json(&SequenceBody { sequence })
                    .map_err(|_| ArtifactReadError::InvalidResponse)?;
                let chunk_resp = Request::send(next_req)
                    .await
                    .map_err(|_| ArtifactReadError::Network)?;
                let chunk_status = chunk_resp.status();
                if chunk_status != 200 {
                    let err_body = read_body(&chunk_resp).await.unwrap_or_default();
                    return Err(map_read_status_error(chunk_status, &err_body));
                }
                if !has_no_store(&chunk_resp) {
                    return Err(ArtifactReadError::InvalidResponse);
                }
                let headers = chunk_resp.headers();
                let h_handle = headers.get("x-artifact-read-handle");
                let h_seq = headers.get("x-artifact-read-sequence");
                let h_len = headers.get("x-artifact-read-length");
                let h_eof = headers.get("x-artifact-read-eof");
                let bytes = chunk_resp
                    .binary()
                    .await
                    .map_err(|_| ArtifactReadError::Network)?;
                let (_, eof) = validate_chunk_headers(
                    h_handle.as_deref(),
                    h_seq.as_deref(),
                    h_len.as_deref(),
                    h_eof.as_deref(),
                    &opened.handle_id,
                    sequence,
                    bytes.len(),
                )?;
                acc.push_chunk(bytes)?;
                if eof {
                    // Server closes the reader automatically at EOF; do not send /ack or DELETE.
                    guard.handle_id = None;
                    break;
                }
                let ack_req = Request::post(&ack_path)
                    .json(&SequenceBody { sequence })
                    .map_err(|_| ArtifactReadError::InvalidResponse)?;
                let ack_resp = Request::send(ack_req)
                    .await
                    .map_err(|_| ArtifactReadError::Network)?;
                let ack_status = ack_resp.status();
                let ack_no_store = has_no_store(&ack_resp);
                let ack_body = read_body(&ack_resp)
                    .await
                    .map_err(|_| ArtifactReadError::InvalidResponse)?;
                if ack_status != 200 {
                    return Err(map_read_status_error(ack_status, &ack_body));
                }
                if !ack_no_store || ack_body.len() > MAX_METADATA_RESPONSE_BYTES {
                    return Err(ArtifactReadError::InvalidResponse);
                }
                let ack = serde_json::from_str::<ArtifactReadAcknowledged>(&ack_body)
                    .map_err(|_| ArtifactReadError::InvalidResponse)?;
                if ack.handle_id != opened.handle_id || ack.sequence != sequence {
                    return Err(ArtifactReadError::InvalidResponse);
                }
                sequence = sequence
                    .checked_add(1)
                    .ok_or(ArtifactReadError::InvalidResponse)?;
            }

            acc.finalize(&opened.sha256)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = mode;
            Err(ArtifactReadError::Unavailable)
        }
    })
}

#[cfg(any(target_arch = "wasm32", test))]
#[inline(never)]
fn decode_delete_artifact(
    status: u16,
    no_store: bool,
    body: &str,
    expected_id: &str,
) -> Result<openmybot_contracts::artifacts::ArtifactDeletionReceipt, ArtifactDeleteError> {
    use openmybot_contracts::artifacts::{
        ArtifactDeletionReceipt, ArtifactDeletionState, ArtifactInjectedCopies,
    };

    match status {
        200 | 202 => {
            if !no_store || body.len() > MAX_METADATA_RESPONSE_BYTES {
                return Err(ArtifactDeleteError::InvalidResponse);
            }
            let receipt = serde_json::from_str::<ArtifactDeletionReceipt>(body)
                .map_err(|_| ArtifactDeleteError::InvalidResponse)?;
            let expected_state = if status == 200 {
                ArtifactDeletionState::Deleted
            } else {
                ArtifactDeletionState::Pending
            };
            if receipt.artifact_id != expected_id
                || receipt.state != expected_state
                || receipt.injected_copies
                    != ArtifactInjectedCopies::RetainedUntilThreadHistoryClear
            {
                return Err(ArtifactDeleteError::InvalidResponse);
            }
            Ok(receipt)
        }
        401 => Err(
            if super::status_error_with_body(status, body) == ApiError::LocalConfirmationRequired {
                ArtifactDeleteError::LocalConfirmationRequired
            } else {
                ArtifactDeleteError::Unauthorized
            },
        ),
        403 => Err(ArtifactDeleteError::Forbidden),
        404 => Err(ArtifactDeleteError::NotFound),
        409 => Err(ArtifactDeleteError::Conflict),
        503 => Err(ArtifactDeleteError::Unavailable),
        _ => Err(ArtifactDeleteError::InvalidResponse),
    }
}

/// Delete one explicitly saved artifact (`DELETE /api/artifacts/{id}`).
///
/// Surfaces `401 identity_sensitive_write_session_not_fresh` as
/// `ArtifactDeleteError::LocalConfirmationRequired` without auto-replaying.
#[inline(never)]
pub(crate) fn delete_artifact(
    artifact_id: String,
) -> std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    openmybot_contracts::artifacts::ArtifactDeletionReceipt,
                    ArtifactDeleteError,
                >,
            >,
    >,
> {
    Box::pin(async move {
        let path = metadata_path(&artifact_id).map_err(|_| ArtifactDeleteError::InvalidResponse)?;
        #[cfg(target_arch = "wasm32")]
        {
            use super::request::{Request, read_body};
            let response = Request::send(Request::delete(&path))
                .await
                .map_err(|_| ArtifactDeleteError::Network)?;
            let status = response.status();
            let no_store = has_no_store(&response);
            let body = read_body(&response).await.unwrap_or_default();
            decode_delete_artifact(status, no_store, &body, &artifact_id)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = path;
            Err(ArtifactDeleteError::Unavailable)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::{
        artifacts::ArtifactRecordMetadata,
        ids::{DeploymentId, RunId, TenantId, ThreadId},
    };

    const REQUEST: &str = "019a7778-abcd-7abc-8abc-0123456789ab";
    const ARTIFACT: &str = "019a7778-abcd-7abc-8abc-0123456789ac";
    const OPERATION: &str = "019a7778-abcd-7abc-8abc-0123456789ad";

    fn packet() -> SaveRunMessageTextArtifact {
        SaveRunMessageTextArtifact {
            request_id: REQUEST.into(),
            source_thread_id: ThreadId::new("019a7778-abcd-8abc-8abc-0123456789ab"),
            source_run_id: RunId::new("opaque run"),
            source_message_id: "exact-message".into(),
            expected_sha256: "1".repeat(64),
        }
    }

    fn receipt() -> ArtifactRegistrationReceipt {
        let input = packet();
        ArtifactRegistrationReceipt {
            operation_id: OPERATION.into(),
            artifact_id: ARTIFACT.into(),
            request_id: input.request_id,
            owner_actor_id: ActorId::new("actor"),
            source_thread_id: input.source_thread_id,
            source_run_id: input.source_run_id,
            source_message_id: input.source_message_id,
            source_call_seq: None,
            source_attempt_seq: None,
        }
    }

    fn record() -> ArtifactRecordMetadata {
        let ack = receipt();
        ArtifactRecordMetadata {
            artifact_id: ack.artifact_id,
            deployment_id: DeploymentId::new("deployment"),
            tenant_id: TenantId::new("tenant"),
            dataset_id: "dataset".into(),
            owner_actor_id: ack.owner_actor_id.clone(),
            workspace: ArtifactWorkspace::Thread {
                id: ack.source_thread_id.as_str().into(),
            },
            source_thread_id: ack.source_thread_id,
            source_run_id: ack.source_run_id,
            source_call_seq: None,
            source_attempt_seq: None,
            media_type: "text/plain; charset=utf-8".into(),
            byte_length: 7,
            sha256: "2".repeat(64),
            retention_class: ArtifactRetentionClass::ExplicitSaved,
            saved_by: Some(ack.owner_actor_id),
            saved_at: Some(time::OffsetDateTime::UNIX_EPOCH),
        }
    }

    #[test]
    fn save_has_only_five_selectors_and_only_matched_200_is_acknowledged() {
        let input = packet();
        let wire = serde_json::to_value(&input).unwrap();
        assert_eq!(wire.as_object().unwrap().len(), 5);
        let body = serde_json::to_string(&receipt()).unwrap();
        assert!(decode_save(200, true, &body, &input, &ActorId::new("actor")).is_ok());
        for status in [201, 202, 400, 401, 403, 404, 409, 503] {
            assert!(matches!(
                decode_save(status, true, &body, &input, &ActorId::new("actor")),
                Err(SaveError::Unknown(_))
            ));
        }
        assert_eq!(
            decode_save(
                401,
                true,
                r#"{"code":"identity_sensitive_write_session_not_fresh"}"#,
                &input,
                &ActorId::new("actor"),
            ),
            Err(SaveError::LocalConfirmationRequired)
        );
        assert!(matches!(
            decode_save(
                403,
                true,
                r#"{"code":"identity_sensitive_write_session_not_fresh"}"#,
                &input,
                &ActorId::new("actor"),
            ),
            Err(SaveError::Unknown(ApiError::Forbidden))
        ));
        assert!(decode_save(200, false, &body, &input, &ActorId::new("actor")).is_err());
    }

    #[test]
    fn save_receipt_get_has_original_locator_only_and_refusals_stay_unconfirmed() {
        let input = packet();
        let actor = ActorId::new("actor");
        assert_eq!(
            save_receipt_path(&input, &actor).unwrap(),
            format!("/api/artifacts/save-requests/{REQUEST}")
        );
        let body = serde_json::to_string(&receipt()).unwrap();
        assert_eq!(
            decode_save_receipt(200, true, &body, &input, &actor),
            Ok(receipt())
        );
        for status in [201, 202, 204, 400, 401, 403, 404, 409, 410, 500, 503] {
            assert_eq!(
                decode_save_receipt(status, true, &body, &input, &actor),
                Err(ReceiptReadError::Unconfirmed),
                "{status}"
            );
        }
        for request in [
            REQUEST.to_uppercase(),
            format!("{REQUEST}?actor=other"),
            format!("{REQUEST}/receipt"),
            "".into(),
        ] {
            let mut bad = input.clone();
            bad.request_id = request;
            assert_eq!(
                save_receipt_path(&bad, &actor),
                Err(ReceiptReadError::Unconfirmed)
            );
        }
    }

    #[test]
    fn save_receipt_get_does_not_trust_foreign_extra_missing_or_cacheable_receipts() {
        let input = packet();
        let actor = ActorId::new("actor");
        let good = serde_json::to_value(receipt()).unwrap();
        for field in [
            "operationId",
            "artifactId",
            "requestId",
            "ownerActorId",
            "sourceThreadId",
            "sourceRunId",
            "sourceMessageId",
            "sourceCallSeq",
            "sourceAttemptSeq",
            "authGeneration",
            "windowBinding",
            "expectedSha256",
        ] {
            let mut bad = good.clone();
            bad[field] = if field.ends_with("Seq") {
                serde_json::json!(1)
            } else {
                serde_json::json!("foreign")
            };
            assert_eq!(
                decode_save_receipt(200, true, &bad.to_string(), &input, &actor),
                Err(ReceiptReadError::Unconfirmed),
                "{field}"
            );
        }
        for field in ["sourceCallSeq", "sourceAttemptSeq"] {
            let mut bad = good.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert_eq!(
                decode_save_receipt(200, true, &bad.to_string(), &input, &actor),
                Err(ReceiptReadError::Unconfirmed)
            );
        }
        for (no_store, body) in [
            (false, good.to_string()),
            (true, " ".repeat(MAX_METADATA_RESPONSE_BYTES + 1)),
            (true, "{}".into()),
        ] {
            assert_eq!(
                decode_save_receipt(200, no_store, &body, &input, &actor),
                Err(ReceiptReadError::Unconfirmed)
            );
        }
    }

    #[test]
    fn every_receipt_identity_and_tool_provenance_is_checked() {
        for field in [
            "requestId",
            "operationId",
            "artifactId",
            "ownerActorId",
            "sourceThreadId",
            "sourceRunId",
            "sourceMessageId",
            "sourceCallSeq",
            "sourceAttemptSeq",
            "replayed",
        ] {
            let mut wire = serde_json::to_value(receipt()).unwrap();
            wire[field] = if field.ends_with("Seq") {
                serde_json::json!(1)
            } else {
                serde_json::json!("wrong")
            };
            assert!(
                decode_save(
                    200,
                    true,
                    &wire.to_string(),
                    &packet(),
                    &ActorId::new("actor")
                )
                .is_err(),
                "{field}"
            );
        }
        for field in ["sourceCallSeq", "sourceAttemptSeq"] {
            let mut wire = serde_json::to_value(receipt()).unwrap();
            wire.as_object_mut().unwrap().remove(field);
            assert!(
                decode_save(
                    200,
                    true,
                    &wire.to_string(),
                    &packet(),
                    &ActorId::new("actor")
                )
                .is_err()
            );
        }
    }

    #[test]
    fn failed_partial_keeps_actual_zero_length_and_actual_digest() {
        let mut actual = record();
        actual.byte_length = 0;
        let body = serde_json::to_string(&ArtifactMetadata::FailedPartial(actual.clone())).unwrap();
        let decoded = decode_metadata(
            200,
            true,
            &body,
            &receipt(),
            &ActorId::new("actor"),
            &ThreadRunAnchor::DirectBot,
        )
        .unwrap();
        assert_eq!(decoded, ArtifactMetadata::FailedPartial(actual));
        assert_ne!(record().sha256, packet().expected_sha256);
    }

    #[test]
    fn metadata_rejects_wrong_scope_extra_fields_and_unregistered_status() {
        let good = serde_json::to_value(ArtifactMetadata::Available(record())).unwrap();
        for (field, value) in [
            ("ownerActorId", serde_json::json!("other")),
            ("artifactId", serde_json::json!(REQUEST)),
            ("sourceRunId", serde_json::json!("other")),
            ("sourceCallSeq", serde_json::json!(1)),
            ("byteLength", serde_json::json!(MAX_ARTIFACT_BYTES + 1)),
            ("status", serde_json::json!("ready")),
            ("downloadUrl", serde_json::json!("file:///private")),
            (
                "workspace",
                serde_json::json!({"kind":"thread","id":"other"}),
            ),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert_eq!(
                decode_metadata(
                    200,
                    true,
                    &bad.to_string(),
                    &receipt(),
                    &ActorId::new("actor"),
                    &ThreadRunAnchor::DirectBot,
                ),
                Err(MetadataError::InvalidResponse),
                "{field}"
            );
        }
        assert_eq!(
            decode_metadata(
                200,
                false,
                &good.to_string(),
                &receipt(),
                &ActorId::new("actor"),
                &ThreadRunAnchor::DirectBot,
            ),
            Err(MetadataError::InvalidResponse)
        );
        for field in ["sourceCallSeq", "sourceAttemptSeq", "savedBy", "savedAt"] {
            let mut bad = good.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert_eq!(
                decode_metadata(
                    200,
                    true,
                    &bad.to_string(),
                    &receipt(),
                    &ActorId::new("actor"),
                    &ThreadRunAnchor::DirectBot
                ),
                Err(MetadataError::InvalidResponse)
            );
        }
    }

    #[test]
    fn gone_is_closed_and_never_generic_conflict_or_live_metadata() {
        for (status, body, expected) in [
            (
                410,
                r#"{"code":"artifact_gone","status":"deleted"}"#,
                MetadataError::Gone(ArtifactGoneStatus::Deleted),
            ),
            (
                410,
                r#"{"code":"artifact_gone","status":"expired"}"#,
                MetadataError::Gone(ArtifactGoneStatus::Expired),
            ),
            (
                410,
                r#"{"code":"artifact_gone","status":"available"}"#,
                MetadataError::InvalidResponse,
            ),
            (
                410,
                r#"{"code":"artifact_gone","status":"deleted","sha256":"private"}"#,
                MetadataError::InvalidResponse,
            ),
            (
                401,
                r#"{"code":"unauthenticated"}"#,
                MetadataError::Unauthorized,
            ),
            (404, r#"{"code":"not_found"}"#, MetadataError::NotFound),
            (
                503,
                r#"{"code":"dependency_unavailable"}"#,
                MetadataError::Unavailable,
            ),
        ] {
            assert_eq!(
                decode_metadata(
                    status,
                    true,
                    body,
                    &receipt(),
                    &ActorId::new("actor"),
                    &ThreadRunAnchor::DirectBot,
                ),
                Err(expected)
            );
        }
        assert!(metadata_path(ARTIFACT).unwrap().ends_with(ARTIFACT));
        for id in [
            REQUEST.to_uppercase(),
            format!("{ARTIFACT}?x=1"),
            "request".into(),
        ] {
            assert!(metadata_path(&id).is_err());
        }
    }

    #[test]
    fn source_run_artifacts_enforces_encoding_ordering_and_32_cap() {
        let tid = ThreadId::new("019a7778-abcd-7abc-8abc-0123456789ab");
        let rid = RunId::new("来源/opaque?run=1");
        assert_eq!(
            source_run_artifacts_path(&tid, &rid).unwrap(),
            "/api/artifacts/source-runs/019a7778-abcd-7abc-8abc-0123456789ab/%E6%9D%A5%E6%BA%90%2Fopaque%3Frun%3D1"
        );
        let id1 = "019a7778-abcd-7abc-8abc-0123456789a1";
        let id2 = "019a7778-abcd-7abc-8abc-0123456789a2";
        let ok_body = serde_json::json!({
            "sourceThreadId": tid.as_str(),
            "sourceRunId": rid.as_str(),
            "artifactIds": [id1, id2],
        })
        .to_string();
        assert_eq!(
            decode_source_run_artifacts(200, true, &ok_body, &tid, &rid).unwrap(),
            vec![id1.to_owned(), id2.to_owned()]
        );
        // Unsorted or duplicate rejected.
        let unsorted = serde_json::json!({
            "sourceThreadId": tid.as_str(),
            "sourceRunId": rid.as_str(),
            "artifactIds": [id2, id1],
        })
        .to_string();
        assert_eq!(
            decode_source_run_artifacts(200, true, &unsorted, &tid, &rid),
            Err(ApiError::InvalidResponse)
        );
        let dup = serde_json::json!({
            "sourceThreadId": tid.as_str(),
            "sourceRunId": rid.as_str(),
            "artifactIds": [id1, id1],
        })
        .to_string();
        assert_eq!(
            decode_source_run_artifacts(200, true, &dup, &tid, &rid),
            Err(ApiError::InvalidResponse)
        );
        // > 32 rejected.
        let too_many: Vec<String> = (0..33)
            .map(|i| format!("019a7778-abcd-7abc-8abc-0123456789{i:02x}"))
            .collect();
        let over_cap = serde_json::json!({
            "sourceThreadId": tid.as_str(),
            "sourceRunId": rid.as_str(),
            "artifactIds": too_many,
        })
        .to_string();
        assert_eq!(
            decode_source_run_artifacts(200, true, &over_cap, &tid, &rid),
            Err(ApiError::InvalidResponse)
        );
    }

    #[test]
    fn run_artifact_metadata_accepts_run_output_explicit_saved_failed_partial_and_410() {
        let tid = ThreadId::new("019a7778-abcd-7abc-8abc-0123456789ab");
        let rid = RunId::new("run-1");
        let run_output_json = serde_json::json!({
            "status": "available",
            "artifactId": ARTIFACT,
            "deploymentId": "dep-1",
            "tenantId": "ten-1",
            "datasetId": "ds-1",
            "ownerActorId": "other-actor",
            "workspace": {"kind": "channel", "id": "chan-1"},
            "sourceThreadId": tid.as_str(),
            "sourceRunId": rid.as_str(),
            "sourceCallSeq": 2,
            "sourceAttemptSeq": 1,
            "mediaType": "application/json; charset=utf-8",
            "byteLength": 128,
            "sha256": "a".repeat(64),
            "retentionClass": "run_output",
            "savedBy": null,
            "savedAt": null,
        })
        .to_string();
        assert!(matches!(
            decode_run_artifact_metadata(200, true, &run_output_json, ARTIFACT, &tid, &rid),
            Ok(ArtifactMetadata::Available(_))
        ));

        let failed_partial_json = serde_json::json!({
            "status": "failed_partial",
            "artifactId": ARTIFACT,
            "deploymentId": "dep-1",
            "tenantId": "ten-1",
            "datasetId": "ds-1",
            "ownerActorId": "actor",
            "workspace": {"kind": "thread", "id": tid.as_str()},
            "sourceThreadId": tid.as_str(),
            "sourceRunId": rid.as_str(),
            "sourceCallSeq": null,
            "sourceAttemptSeq": null,
            "mediaType": "application/octet-stream",
            "byteLength": 0,
            "sha256": "b".repeat(64),
            "retentionClass": "explicit_saved",
            "savedBy": "actor",
            "savedAt": "2026-10-01T00:00:00Z",
        })
        .to_string();
        assert!(matches!(
            decode_run_artifact_metadata(200, true, &failed_partial_json, ARTIFACT, &tid, &rid),
            Ok(ArtifactMetadata::FailedPartial(_))
        ));

        // Unpaired call/attempt seq rejected.
        let unpaired =
            run_output_json.replace("\"sourceAttemptSeq\":1", "\"sourceAttemptSeq\":null");
        assert_eq!(
            decode_run_artifact_metadata(200, true, &unpaired, ARTIFACT, &tid, &rid),
            Err(MetadataError::InvalidResponse)
        );
        // 410 tombstone parsed cleanly.
        assert_eq!(
            decode_run_artifact_metadata(
                410,
                true,
                r#"{"code":"artifact_gone","status":"deleted"}"#,
                ARTIFACT,
                &tid,
                &rid,
            ),
            Err(MetadataError::Gone(ArtifactGoneStatus::Deleted))
        );
    }

    #[test]
    fn chunk_headers_streaming_sha256_and_256k_utf8_preview_truncation_are_exact() {
        use sha2::Digest as _;
        assert!(is_previewable_text_media_type("text/plain; charset=utf-8"));
        assert!(is_previewable_text_media_type("TEXT/MARKDOWN"));
        assert!(is_previewable_text_media_type(
            "application/JSON; charset=utf-8"
        ));
        assert!(!is_previewable_text_media_type("application/octet-stream"));
        assert!(!is_previewable_text_media_type("image/png"));

        let handle = REQUEST;
        assert_eq!(
            validate_chunk_headers(
                Some(handle),
                Some("0"),
                Some("5"),
                Some("false"),
                handle,
                0,
                5
            ),
            Ok((5, false))
        );
        assert_eq!(
            validate_chunk_headers(
                Some(handle),
                Some("1"),
                Some("0"),
                Some("true"),
                handle,
                1,
                0
            ),
            Ok((0, true))
        );
        assert_eq!(
            validate_chunk_headers(
                Some(handle),
                Some("1"),
                Some("3"),
                Some("true"),
                handle,
                1,
                3
            ),
            Err(ArtifactReadError::InvalidResponse)
        );
        assert_eq!(
            validate_chunk_headers(
                Some(handle),
                Some("0"),
                Some("5"),
                Some("false"),
                handle,
                0,
                4
            ),
            Err(ArtifactReadError::InvalidResponse)
        );

        // Multi-byte UTF-8 character ("中" = 3 bytes) split right across the preview cap.
        let mut full = vec![b'a'; 7];
        full.extend_from_slice("中文世界".as_bytes()); // 7 + 12 = 19 bytes; cap at 9 cuts inside "中"
        let expected_sha = format!("{:x}", sha2::Sha256::digest(&full));
        let mut acc = StreamReadAccumulator::new(
            full.len() as u64,
            ArtifactReadMode::PreviewText { max_bytes: 9 },
        );
        acc.push_chunk(full[..8].to_vec()).unwrap();
        acc.push_chunk(full[8..].to_vec()).unwrap();
        let output = acc.finalize(&expected_sha).unwrap();
        assert_eq!(
            output,
            ArtifactReadOutput::PreviewText {
                text: "aaaaaaa".to_owned(),
                truncated: true,
            }
        );

        // Wrong digest rejected even when length matches.
        let mut bad = StreamReadAccumulator::new(3, ArtifactReadMode::FullBytes);
        bad.push_chunk(b"abc".to_vec()).unwrap();
        assert_eq!(
            bad.finalize(&"0".repeat(64)),
            Err(ArtifactReadError::IntegrityMismatch)
        );
    }

    #[test]
    fn delete_artifact_decoder_handles_200_202_401_local_confirmation_and_409() {
        use openmybot_contracts::artifacts::ArtifactDeletionState;

        let ok_deleted = serde_json::json!({
            "artifactId": ARTIFACT,
            "state": "deleted",
            "injectedCopies": "retained_until_thread_history_clear",
        })
        .to_string();
        assert_eq!(
            decode_delete_artifact(200, true, &ok_deleted, ARTIFACT)
                .unwrap()
                .state,
            ArtifactDeletionState::Deleted
        );

        let ok_pending = serde_json::json!({
            "artifactId": ARTIFACT,
            "state": "pending",
            "injectedCopies": "retained_until_thread_history_clear",
        })
        .to_string();
        assert_eq!(
            decode_delete_artifact(202, true, &ok_pending, ARTIFACT)
                .unwrap()
                .state,
            ArtifactDeletionState::Pending
        );

        assert_eq!(
            decode_delete_artifact(
                401,
                true,
                r#"{"code":"identity_sensitive_write_session_not_fresh"}"#,
                ARTIFACT,
            ),
            Err(ArtifactDeleteError::LocalConfirmationRequired)
        );
        assert_eq!(
            decode_delete_artifact(401, true, r#"{"code":"unauthenticated"}"#, ARTIFACT),
            Err(ArtifactDeleteError::Unauthorized)
        );
        assert_eq!(
            decode_delete_artifact(409, true, "", ARTIFACT),
            Err(ArtifactDeleteError::Conflict)
        );
        assert_eq!(
            decode_delete_artifact(503, true, "", ARTIFACT),
            Err(ArtifactDeleteError::Unavailable)
        );
    }
}
