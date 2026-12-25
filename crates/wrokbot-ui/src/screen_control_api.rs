//! Bounded same-origin Desktop HTTP framing for browser screen target discovery, control lease
//! transitions, and human input batches (`spec revision R487`).
//!
//! Only performs request path/payload validation and closed response decoding. Session binding,
//! human lease authority, and coordinate projection remain enforced by the host.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use openmybot_contracts::ids::ThreadId;
use openmybot_contracts::screen::{
    MAX_SCREEN_INPUT_BODY_BYTES, MAX_SCREEN_INPUT_EVENTS, ScreenControlAction, ScreenControlMode,
    ScreenControlState, ScreenInputAccepted, ScreenInputBody, ScreenSessionTarget,
    ThreadComputerView,
};

use super::ApiError;

const MAX_THREAD_ID_BYTES: usize = 128;
const MAX_TARGET_SEGMENT_BYTES: usize = 256;
const SCREEN_CONTROL_PATH: &str = "/api/screen/control";
const SCREEN_INPUT_PATH: &str = "/api/screen/input";

pub(crate) fn thread_computer_path(thread_id: &ThreadId) -> Result<String, ApiError> {
    let raw = thread_id.as_str();
    if raw.is_empty()
        || raw.len() > MAX_THREAD_ID_BYTES
        || raw.as_bytes().contains(&0)
        || raw.chars().any(char::is_control)
    {
        return Err(ApiError::NotSubmitted);
    }
    Ok(format!(
        "/api/threads/{}/computer",
        super::encode_url_component(raw)
    ))
}

pub(crate) fn validate_screen_target(target: &ScreenSessionTarget) -> Result<(), ApiError> {
    let computer = target.computer_id.as_str();
    let tab = target.tab_id.as_str();
    if computer.is_empty()
        || computer.len() > MAX_TARGET_SEGMENT_BYTES
        || computer.chars().any(char::is_control)
        || tab.is_empty()
        || tab.len() > MAX_TARGET_SEGMENT_BYTES
        || tab.chars().any(char::is_control)
    {
        return Err(ApiError::InvalidResponse);
    }
    Ok(())
}

pub(crate) fn validate_thread_computer_view(view: &ThreadComputerView) -> Result<(), ApiError> {
    match (&view.target, view.control) {
        (None, ScreenControlMode::None) => Ok(()),
        (Some(target), ScreenControlMode::Bot | ScreenControlMode::Human) => {
            validate_screen_target(target)
        }
        _ => Err(ApiError::InvalidResponse),
    }
}

pub(crate) fn encode_screen_input_body(
    body: &ScreenInputBody,
) -> Result<zeroize::Zeroizing<String>, ApiError> {
    validate_screen_target(body.target()).map_err(|_| ApiError::NotSubmitted)?;
    if body.events().is_empty() || body.events().len() > MAX_SCREEN_INPUT_EVENTS {
        return Err(ApiError::NotSubmitted);
    }
    for event in body.events() {
        event.validate().map_err(|_| ApiError::NotSubmitted)?;
    }
    let serialized =
        zeroize::Zeroizing::new(serde_json::to_string(body).map_err(|_| ApiError::NotSubmitted)?);
    if serialized.len() > MAX_SCREEN_INPUT_BODY_BYTES {
        return Err(ApiError::NotSubmitted);
    }
    Ok(serialized)
}

/// `GET /api/threads/{thread_id}/computer`: read active browser computer target & control mode.
pub(crate) async fn get_thread_computer(
    thread_id: &ThreadId,
) -> Result<ThreadComputerView, ApiError> {
    let path = thread_computer_path(thread_id)?;
    #[cfg(target_arch = "wasm32")]
    {
        use crate::api::request::Request;

        let response = Request::send(Request::get(&path)).await?;
        if response.status() != 200 {
            return Err(super::response_error(&response).await);
        }
        let payload = Request::decode::<ThreadComputerView>(&response).await?;
        validate_thread_computer_view(&payload)?;
        Ok(payload)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = path;
        Err(ApiError::Unavailable)
    }
}

/// `POST /api/screen/control`: request `take`, `release`, or `stop` for one exact browser target.
pub(crate) async fn control_screen_session(
    target: &ScreenSessionTarget,
    action: ScreenControlAction,
) -> Result<ScreenControlState, ApiError> {
    validate_screen_target(target).map_err(|_| ApiError::NotSubmitted)?;
    #[cfg(target_arch = "wasm32")]
    {
        use crate::api::request::Request;
        use openmybot_contracts::screen::ScreenControlBody;

        let body = ScreenControlBody {
            target: target.clone(),
            action,
        };
        let request = Request::post(SCREEN_CONTROL_PATH)
            .json(&body)
            .map_err(|_| ApiError::NotSubmitted)?;
        let response = Request::send(request).await?;
        if response.status() != 200 {
            return Err(super::response_error(&response).await);
        }
        Request::decode::<ScreenControlState>(&response).await
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = action;
        Err(ApiError::Unavailable)
    }
}

/// `POST /api/screen/input`: submit one bounded batch of validated human input events (`1..=32`,
/// JSON `<= 16_384` bytes).
pub(crate) async fn send_screen_input(
    body: &ScreenInputBody,
) -> Result<ScreenInputAccepted, ApiError> {
    let serialized = encode_screen_input_body(body)?;
    #[cfg(target_arch = "wasm32")]
    {
        use crate::api::request::Request;

        let request = Request::post(SCREEN_INPUT_PATH)
            .header("Content-Type", "application/json")
            .body(serialized.as_str())
            .map_err(|_| ApiError::NotSubmitted)?;
        drop(serialized);
        let response = Request::send(request).await?;
        if response.status() != 200 {
            return Err(super::response_error(&response).await);
        }
        Request::decode::<ScreenInputAccepted>(&response).await
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = serialized;
        Err(ApiError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::ids::{ComputerGeneration, ComputerId, TabId};
    use openmybot_contracts::screen::{MAX_SCREEN_TEXT_BYTES, ScreenInputEvent};

    use super::*;

    fn sample_target() -> ScreenSessionTarget {
        ScreenSessionTarget {
            computer_id: ComputerId::new("comp-1"),
            computer_generation: ComputerGeneration::new(2),
            tab_id: TabId::new("tab-1"),
        }
    }

    #[test]
    fn thread_computer_path_encodes_single_segment_and_rejects_malformed_ids() {
        assert_eq!(
            thread_computer_path(&ThreadId::new("thread/1?x=2")).unwrap(),
            "/api/threads/thread%2F1%3Fx%3D2/computer"
        );
        assert_eq!(
            thread_computer_path(&ThreadId::new("thr-abc")).unwrap(),
            "/api/threads/thr-abc/computer"
        );
        for bad in ["", "a\0b", "a\nb", &"t".repeat(MAX_THREAD_ID_BYTES + 1)] {
            assert_eq!(
                thread_computer_path(&ThreadId::new(bad)).unwrap_err(),
                ApiError::NotSubmitted
            );
        }
    }

    #[test]
    fn thread_computer_view_validator_enforces_target_and_control_consistency() {
        let idle = ThreadComputerView {
            target: None,
            url: None,
            title: None,
            control: ScreenControlMode::None,
        };
        assert!(validate_thread_computer_view(&idle).is_ok());

        let active = ThreadComputerView {
            target: Some(sample_target()),
            url: Some("https://example.test/".to_owned()),
            title: Some("Example".to_owned()),
            control: ScreenControlMode::Bot,
        };
        assert!(validate_thread_computer_view(&active).is_ok());

        // Control without target or target with None control must fail closed.
        assert_eq!(
            validate_thread_computer_view(&ThreadComputerView {
                target: None,
                url: None,
                title: None,
                control: ScreenControlMode::Human,
            })
            .unwrap_err(),
            ApiError::InvalidResponse
        );
        assert_eq!(
            validate_thread_computer_view(&ThreadComputerView {
                target: Some(sample_target()),
                url: None,
                title: None,
                control: ScreenControlMode::None,
            })
            .unwrap_err(),
            ApiError::InvalidResponse
        );
        // Empty computer_id or tab_id fails closed.
        assert_eq!(
            validate_thread_computer_view(&ThreadComputerView {
                target: Some(ScreenSessionTarget {
                    computer_id: ComputerId::new(""),
                    computer_generation: ComputerGeneration::new(1),
                    tab_id: TabId::new("tab-1"),
                }),
                url: None,
                title: None,
                control: ScreenControlMode::Bot,
            })
            .unwrap_err(),
            ApiError::InvalidResponse
        );
    }

    #[test]
    fn encode_screen_input_body_enforces_16kib_body_limit() {
        let small = ScreenInputBody::new(
            sample_target(),
            vec![ScreenInputEvent::Text {
                text: "hello".to_owned(),
            }],
        )
        .unwrap();
        assert!(encode_screen_input_body(&small).is_ok());

        // 32 maximum-length (512 B) text events exceed 16_384 B once wrapped in JSON.
        let oversized = ScreenInputBody::new(
            sample_target(),
            (0..MAX_SCREEN_INPUT_EVENTS)
                .map(|_| ScreenInputEvent::Text {
                    text: "a".repeat(MAX_SCREEN_TEXT_BYTES),
                })
                .collect(),
        )
        .unwrap();
        assert_eq!(
            encode_screen_input_body(&oversized).unwrap_err(),
            ApiError::NotSubmitted
        );
    }
}
