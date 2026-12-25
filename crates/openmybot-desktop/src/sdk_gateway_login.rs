//! Desktop Local synchronous authorization URL receiver for SDK gateway login (`spec revision R490`).

use std::fmt;
use std::time::Duration;

use openmybot_contracts::request_binding::{
    GatewayAuthorizationCallbackUrlReceiver, HostRequestBindingError,
};
use url::Url;

use crate::system_browser::{
    MAX_SYSTEM_BROWSER_URL_BYTES, SYSTEM_BROWSER_OPEN_TIMEOUT, SystemBrowserError,
    open_https_url_in_system_browser_sync,
};

const AUTHORIZE_PATH: &str = "/oauth/desktop/authorize";

type OpenUrlFn = fn(&str, Duration) -> Result<(), SystemBrowserError>;

/// Desktop Local receiver that strictly re-validates every authorization URL before invoking the
/// shared macOS `/usr/bin/open` system-browser helper.
pub(crate) struct DesktopSdkGatewayCallbackUrlReceiver {
    expected_origin: String,
    opener: OpenUrlFn,
}

impl fmt::Debug for DesktopSdkGatewayCallbackUrlReceiver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DesktopSdkGatewayCallbackUrlReceiver([redacted])")
    }
}

impl DesktopSdkGatewayCallbackUrlReceiver {
    /// Construct the sole production receiver bound to the canonical HTTPS gateway origin.
    pub(crate) fn new(origin: &str) -> Result<Self, HostRequestBindingError> {
        let expected_origin = normalize_https_origin(origin)?;
        Ok(Self {
            expected_origin,
            opener: open_https_url_in_system_browser_sync,
        })
    }

    #[cfg(test)]
    fn new_with_opener(origin: &str, opener: OpenUrlFn) -> Result<Self, HostRequestBindingError> {
        let expected_origin = normalize_https_origin(origin)?;
        Ok(Self {
            expected_origin,
            opener,
        })
    }
}

impl GatewayAuthorizationCallbackUrlReceiver for DesktopSdkGatewayCallbackUrlReceiver {
    fn accept_url(&self, url: &str) -> Result<(), HostRequestBindingError> {
        validate_sdk_gateway_authorization_url(&self.expected_origin, url)?;
        (self.opener)(url, SYSTEM_BROWSER_OPEN_TIMEOUT)
            .map_err(|_| HostRequestBindingError::Unavailable)
    }
}

fn normalize_https_origin(raw: &str) -> Result<String, HostRequestBindingError> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.len() > MAX_SYSTEM_BROWSER_URL_BYTES
        || raw.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(HostRequestBindingError::Unavailable);
    }
    let parsed = Url::parse(raw).map_err(|_| HostRequestBindingError::Unavailable)?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(HostRequestBindingError::Unavailable);
    }
    let trimmed_path = parsed.path().trim_end_matches('/');
    if !matches!(trimmed_path, "" | "/api/v4") {
        return Err(HostRequestBindingError::Unavailable);
    }
    Ok(parsed.origin().ascii_serialization())
}

pub(crate) fn validate_sdk_gateway_authorization_url(
    expected_origin: &str,
    url: &str,
) -> Result<(), HostRequestBindingError> {
    if url.is_empty()
        || url.len() > MAX_SYSTEM_BROWSER_URL_BYTES
        || url.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(HostRequestBindingError::NotCurrent);
    }
    let parsed = Url::parse(url).map_err(|_| HostRequestBindingError::NotCurrent)?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(HostRequestBindingError::NotCurrent);
    }
    if parsed.origin().ascii_serialization() != expected_origin {
        return Err(HostRequestBindingError::NotCurrent);
    }
    if parsed.path() != AUTHORIZE_PATH {
        return Err(HostRequestBindingError::NotCurrent);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static LAUNCH_COUNT: AtomicUsize = AtomicUsize::new(0);

    fn counting_opener(_url: &str, _timeout: Duration) -> Result<(), SystemBrowserError> {
        LAUNCH_COUNT.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    #[test]
    fn receiver_rejects_four_invalid_url_classes_with_zero_subprocess_launches() {
        LAUNCH_COUNT.store(0, Ordering::SeqCst);
        let receiver = DesktopSdkGatewayCallbackUrlReceiver::new_with_opener(
            "https://gateway.example.test/api/v4",
            counting_opener,
        )
        .expect("receiver");

        // 1. Non-https scheme
        assert_eq!(
            receiver.accept_url("http://gateway.example.test/oauth/desktop/authorize?state=abc"),
            Err(HostRequestBindingError::NotCurrent)
        );
        // 2. Different origin
        assert_eq!(
            receiver.accept_url("https://evil.example.test/oauth/desktop/authorize?state=abc"),
            Err(HostRequestBindingError::NotCurrent)
        );
        // 3. Different path
        assert_eq!(
            receiver.accept_url("https://gateway.example.test/oauth/other?state=abc"),
            Err(HostRequestBindingError::NotCurrent)
        );
        // 4. Over-length URL (> 2048 bytes)
        let oversized = format!(
            "https://gateway.example.test/oauth/desktop/authorize?state={}",
            "a".repeat(2040)
        );
        assert!(oversized.len() > 2048);
        assert_eq!(
            receiver.accept_url(&oversized),
            Err(HostRequestBindingError::NotCurrent)
        );
        // Also reject userinfo and fragment
        assert_eq!(
            receiver
                .accept_url("https://user@gateway.example.test/oauth/desktop/authorize?state=abc"),
            Err(HostRequestBindingError::NotCurrent)
        );
        assert_eq!(
            receiver
                .accept_url("https://gateway.example.test/oauth/desktop/authorize?state=abc#frag"),
            Err(HostRequestBindingError::NotCurrent)
        );
        assert_eq!(LAUNCH_COUNT.load(Ordering::SeqCst), 0);

        // Valid URL launches exactly once.
        receiver
            .accept_url("https://gateway.example.test/oauth/desktop/authorize?state=abc")
            .expect("valid url accepted");
        assert_eq!(LAUNCH_COUNT.load(Ordering::SeqCst), 1);
    }
}
