//! Candidate enumeration, four-category closed exclusion rules, and target identity helpers
//! (`spec revision R491` §10.7 items 3–4).

use std::collections::HashSet;

use openmybot_contracts::native_control::{
    MAX_NATIVE_DISPLAY_TEXT_BYTES, MAX_NATIVE_TARGET_CANDIDATES, NATIVE_CANDIDATE_ID_PREFIX,
    NATIVE_CONTROL_SCHEMA_VERSION, NativeTargetCandidate, NativeTargetCandidatesResponse,
};
use wrok_bot_macos_accessibility::{AccessibilityError, CodeSigningIdentity};

use crate::native::identity::{
    CoordinateTransform, LogicalRect, NativeDisplayId, NativeTarget, NativeWindowId,
    ObservationGeneration, OsSessionId,
};

use super::{CapturedProcess, MacOsNativeOs, OsWindowKey, truncate_utf8};

/// Exact closed set of 15 excluded terminal, script-host, automation, and secret-manager
/// code-signing identifiers (`spec revision R491` §10.7 item 4c).
pub(crate) const EXCLUDED_SIGNING_IDENTIFIERS: [&str; 15] = [
    "com.apple.Terminal",
    "com.apple.ScriptEditor2",
    "com.apple.Automator",
    "com.apple.shortcuts",
    "com.apple.keychainaccess",
    "com.apple.Passwords",
    "com.apple.systempreferences",
    "com.googlecode.iterm2",
    "dev.warp.Warp-Stable",
    "com.mitchellh.ghostty",
    "net.kovidgoyal.kitty",
    "org.alacritty",
    "com.github.wez.wezterm",
    "co.zeit.hyper",
    "org.tabby",
];

/// Evaluate the four-category closed exclusion policy for a candidate process.
///
/// Returns `true` when the process MUST be excluded from candidate listings and grants.
pub(crate) fn is_excluded_process(
    self_identity: &CodeSigningIdentity,
    candidate: &CodeSigningIdentity,
) -> bool {
    // Rule (d): indeterminate — missing executable path, failed signing lookup, or missing signing ID.
    let Some(exec_path) = candidate
        .executable_path
        .as_deref()
        .filter(|path| !path.is_empty())
    else {
        return true;
    };
    if !candidate.signing_verified {
        return true;
    }
    let Some(signing_id) = candidate
        .signing_identifier
        .as_deref()
        .filter(|id| !id.is_empty())
    else {
        return true;
    };

    // Rule (a): this product — same PID, executable inside current `.app` bundle, matching Team ID
    // (when current process has a Team ID), or `com.acosmi.wrokbot` / `com.acosmi.*` signing ID.
    if candidate.pid == self_identity.pid {
        return true;
    }
    if let Some(self_exec) = self_identity.executable_path.as_deref() {
        if exec_path == self_exec {
            return true;
        }
        if let Some(bundle_prefix) = app_bundle_prefix(self_exec)
            && exec_path.starts_with(bundle_prefix)
        {
            return true;
        }
    }
    if let Some(self_team) = self_identity
        .team_identifier
        .as_deref()
        .filter(|team| !team.is_empty())
        && candidate.team_identifier.as_deref() == Some(self_team)
    {
        return true;
    }
    if signing_id == "com.acosmi.wrokbot" || signing_id.starts_with("com.acosmi.") {
        return true;
    }

    // Rule (b): system components under `/System/Library/` or `/usr/libexec/`.
    if exec_path.starts_with("/System/Library/") || exec_path.starts_with("/usr/libexec/") {
        return true;
    }

    // Rule (c): closed set of 15 excluded signing identifiers.
    if EXCLUDED_SIGNING_IDENTIFIERS.contains(&signing_id) {
        return true;
    }

    false
}

/// Extract the enclosing `.app/` prefix (inclusive) when `exec_path` resides inside a macOS bundle.
fn app_bundle_prefix(exec_path: &str) -> Option<&str> {
    let idx = exec_path.find(".app/")?;
    Some(&exec_path[..idx + ".app/".len()])
}

/// Opaque candidate record retained per actor for the latest listing only.
#[derive(Clone, Debug)]
pub(crate) struct IssuedCandidate {
    pub(crate) candidate_id: String,
    pub(crate) pid: i32,
    pub(crate) window_key: OsWindowKey,
    pub(crate) app_name: String,
    pub(crate) display_id: u32,
    pub(crate) width: f64,
    pub(crate) height: f64,
}

/// Mint a random opaque candidate identifier (`nc-` + 32 lowercase hexadecimal characters).
pub(crate) fn mint_candidate_id() -> Result<String, AccessibilityError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| AccessibilityError::Unavailable)?;
    let mut out = String::with_capacity(NATIVE_CANDIDATE_ID_PREFIX.len() + 32);
    out.push_str(NATIVE_CANDIDATE_ID_PREFIX);
    for byte in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Enumerate eligible on-screen layer-0 windows subject to exclusion rules, subrole filter,
/// non-minimized check, 64-candidate cap, and action-priority yielding between PIDs.
pub(crate) fn enumerate_candidates(
    os: &dyn MacOsNativeOs,
    seen_windows: &mut Vec<OsWindowKey>,
) -> Result<(NativeTargetCandidatesResponse, Vec<IssuedCandidate>), AccessibilityError> {
    let self_identity = os.self_code_identity()?;
    let owners = os.list_on_screen_layer0_windows()?;

    let mut seen_pids = HashSet::new();
    let mut issued = Vec::new();
    let mut dto_candidates = Vec::new();
    let mut truncated = false;

    for owner in owners {
        if owner.pid <= 0 || !seen_pids.insert(owner.pid) {
            continue;
        }
        if os.should_yield_for_action() {
            return Err(AccessibilityError::YieldedForAction);
        }
        let code_id = match os.process_code_identity(owner.pid) {
            Ok(id) => id,
            Err(AccessibilityError::YieldedForAction) => {
                return Err(AccessibilityError::YieldedForAction);
            }
            // Indeterminate process identity -> rule (d) excludes it.
            Err(_) => continue,
        };
        if is_excluded_process(&self_identity, &code_id) {
            continue;
        }
        let windows = match os.list_application_windows(owner.pid) {
            Ok(list) => list,
            Err(AccessibilityError::YieldedForAction) => {
                return Err(AccessibilityError::YieldedForAction);
            }
            Err(AccessibilityError::NotTrusted) => return Err(AccessibilityError::NotTrusted),
            Err(_) => continue,
        };
        // Record every interned window handle immediately (before filtering, >64 truncation, or
        // early `?` errors) so the adapter can release all unreferenced handles cleanly.
        seen_windows.extend(windows.iter().map(|window| window.key));
        let app_name = truncate_utf8(&owner.owner_name, MAX_NATIVE_DISPLAY_TEXT_BYTES);
        for window in windows {
            if window.minimized {
                continue;
            }
            let valid_subrole = matches!(
                window.subrole.as_deref(),
                Some("AXStandardWindow" | "AXDialog")
            );
            if !valid_subrole {
                continue;
            }
            let Some(display_id) = window.display_id else {
                continue;
            };
            if !window.width.is_finite()
                || !window.height.is_finite()
                || window.width <= 0.0
                || window.height <= 0.0
            {
                continue;
            }
            if issued.len() >= MAX_NATIVE_TARGET_CANDIDATES {
                truncated = true;
                break;
            }
            let candidate_id = mint_candidate_id()?;
            let window_title = truncate_utf8(&window.title, MAX_NATIVE_DISPLAY_TEXT_BYTES);
            dto_candidates.push(NativeTargetCandidate {
                candidate_id: candidate_id.clone(),
                app_name: app_name.clone(),
                window_title: window_title.clone(),
            });
            issued.push(IssuedCandidate {
                candidate_id,
                pid: owner.pid,
                window_key: window.key,
                app_name: app_name.clone(),
                display_id,
                width: window.width,
                height: window.height,
            });
        }
        if truncated {
            break;
        }
    }

    Ok((
        NativeTargetCandidatesResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            candidates: dto_candidates,
            truncated,
        },
        issued,
    ))
}

/// Build a verified [`NativeTarget`] from trusted macOS installation, UID, process-birth, window,
/// display, and logical bounds observations (`spec revision R491` §10.7 item 3).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_native_target(
    installation_id: &str,
    uid: u32,
    process: &CapturedProcess,
    window_id: &NativeWindowId,
    display_id: u32,
    width: f64,
    height: f64,
    generation: ObservationGeneration,
) -> NativeTarget {
    NativeTarget::from_trusted_host(
        installation_id.to_owned(),
        uid.to_string(),
        OsSessionId::new(format!("uid:{uid}")),
        process.boot_id.clone(),
        process.pid,
        process.start_time,
        window_id.clone(),
        NativeDisplayId::new(display_id.to_string()),
        CoordinateTransform {
            scale_factor: 1.0,
            bounds: LogicalRect {
                x: 0.0,
                y: 0.0,
                width,
                height,
            },
        },
        generation,
    )
}
