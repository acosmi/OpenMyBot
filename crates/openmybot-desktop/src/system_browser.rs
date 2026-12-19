//! Shared macOS system-browser handoff helper (`spec revision R486` / `R490`).
//!
//! Launches `/usr/bin/open` directly without a shell, with a single HTTPS URL argument and null
//! stdio, waiting synchronously on the calling thread up to the bounded timeout.

#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
#[cfg(target_os = "macos")]
use std::thread;
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;

/// Maximum UTF-8 bytes accepted for a system-browser HTTPS authorization URL.
pub(crate) const MAX_SYSTEM_BROWSER_URL_BYTES: usize = 2048;

/// Maximum time the host waits for `/usr/bin/open` to hand a URL to LaunchServices.
pub(crate) const SYSTEM_BROWSER_OPEN_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "macos")]
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Closed, URL-free error returned by [`open_https_url_in_system_browser_sync`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SystemBrowserError {
    InvalidUrl,
    #[cfg(not(target_os = "macos"))]
    UnsupportedPlatform,
    #[cfg(target_os = "macos")]
    LaunchFailed,
    #[cfg(target_os = "macos")]
    TimedOut,
    #[cfg(target_os = "macos")]
    NonZeroExit,
}

/// Hand one already-validated HTTPS URL to the system default browser using `/usr/bin/open` on
/// macOS, waiting synchronously on the calling thread for at most `timeout`.
pub(crate) fn open_https_url_in_system_browser_sync(
    url: &str,
    timeout: Duration,
) -> Result<(), SystemBrowserError> {
    if url.is_empty()
        || url.len() > MAX_SYSTEM_BROWSER_URL_BYTES
        || !url.starts_with("https://")
        || url.starts_with('-')
        || url.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        || timeout.is_zero()
    {
        return Err(SystemBrowserError::InvalidUrl);
    }
    #[cfg(target_os = "macos")]
    {
        run_program_sync("/usr/bin/open", url, timeout)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (url, timeout);
        Err(SystemBrowserError::UnsupportedPlatform)
    }
}

#[cfg(target_os = "macos")]
fn run_program_sync(program: &str, arg: &str, timeout: Duration) -> Result<(), SystemBrowserError> {
    let mut child = Command::new(program)
        .arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| SystemBrowserError::LaunchFailed)?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(SystemBrowserError::NonZeroExit)
                };
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SystemBrowserError::TimedOut);
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(POLL_INTERVAL));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SystemBrowserError::LaunchFailed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_urls_before_spawning() {
        for bad in [
            "",
            "http://example.test/oauth/desktop/authorize",
            "-a https://example.test",
            "https://example.test/a b",
            "https://example.test/a\nb",
            &format!("https://example.test/{}", "a".repeat(2040)),
        ] {
            assert_eq!(
                open_https_url_in_system_browser_sync(bad, SYSTEM_BROWSER_OPEN_TIMEOUT),
                Err(SystemBrowserError::InvalidUrl)
            );
        }
        assert_eq!(
            open_https_url_in_system_browser_sync("https://example.test/", Duration::ZERO),
            Err(SystemBrowserError::InvalidUrl)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sync_runner_handles_success_nonzero_and_timeout() {
        assert_eq!(
            run_program_sync("/usr/bin/true", "unused", Duration::from_secs(1)),
            Ok(())
        );
        assert_eq!(
            run_program_sync("/usr/bin/false", "unused", Duration::from_secs(1)),
            Err(SystemBrowserError::NonZeroExit)
        );
        assert_eq!(
            run_program_sync("/bin/sleep", "5", Duration::from_millis(50)),
            Err(SystemBrowserError::TimedOut)
        );
    }
}
