//! The user-level macOS LaunchAgent file, managed independently of the daemon socket.

use omb_daemon::{DaemonError, DataDirectoryInput, resolve_data_dir};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions, Permissions},
    io::{ErrorKind, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const LABEL: &str = "com.acosmi.openmybot";
const PLIST: &str = "com.acosmi.openmybot.plist";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAction {
    Install,
    Uninstall,
    Status,
}

pub fn manage_service(
    action: ServiceAction,
    launch_agents_dir: Option<PathBuf>,
    data_dir: DataDirectoryInput,
) -> Result<Value, DaemonError> {
    let directory = match launch_agents_dir {
        Some(path) if path.is_absolute() => path,
        Some(path) if !path.as_os_str().is_empty() => std::env::current_dir()
            .map_err(|_| DaemonError::InternalError)?
            .join(path),
        Some(_) => return Err(DaemonError::InvalidArguments),
        None => data_dir
            .home
            .as_ref()
            .filter(|home| home.is_absolute())
            .ok_or(DaemonError::InvalidArguments)?
            .join("Library/LaunchAgents"),
    };
    let path = directory.join(PLIST);
    let path_text = path.to_str().ok_or(DaemonError::InvalidArguments)?;
    let installed = match action {
        ServiceAction::Install => {
            let data_dir = resolve_data_dir(data_dir)?;
            let exe = std::env::current_exe().map_err(|_| DaemonError::InternalError)?;
            let exe = xml_path(&exe)?;
            let stdout = xml_path(&data_dir.join("logs/launchd.out.log"))?;
            let stderr = xml_path(&data_dir.join("logs/launchd.err.log"))?;
            let working_dir = xml_path(&data_dir)?;
            // Decimal Umask 63 (octal 077) gives launchd's logs the daemon's required 0600 mode.
            let xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>--data-dir</string>
        <string>{working_dir}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>WorkingDirectory</key>
    <string>{working_dir}</string>
    <key>StandardOutPath</key>
    <string>{stdout}</string>
    <key>StandardErrorPath</key>
    <string>{stderr}</string>
    <key>Umask</key>
    <integer>63</integer>
</dict>
</plist>
"#
            );
            let error = DaemonError::InternalError;
            fs::create_dir_all(&directory).map_err(|_| error)?;
            let temporary = directory.join(format!(".{PLIST}.{}.tmp", std::process::id()));
            let mut file = OpenOptions::new()
                .mode(0o600)
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|_| error)?;
            let written = file
                .write_all(xml.as_bytes())
                .and_then(|()| file.set_permissions(Permissions::from_mode(0o644)))
                .and_then(|()| file.sync_all())
                .and_then(|()| fs::rename(&temporary, &path));
            if written.is_err() {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
            true
        }
        ServiceAction::Uninstall => {
            match fs::remove_file(&path) {
                Ok(()) => (),
                Err(error) if error.kind() == ErrorKind::NotFound => (),
                Err(_) => return Err(DaemonError::InternalError),
            }
            false
        }
        ServiceAction::Status => match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata.is_file(),
            Err(error) if error.kind() == ErrorKind::NotFound => false,
            Err(_) => return Err(DaemonError::InternalError),
        },
    };
    Ok(json!({"installed": installed, "path": path_text}))
}

fn xml_path(path: &Path) -> Result<String, DaemonError> {
    let path = path.to_str().ok_or(DaemonError::InvalidArguments)?;
    let mut escaped = String::with_capacity(path.len());
    for character in path.chars() {
        let entity = match character {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            '\t' => "&#9;",
            '\n' => "&#10;",
            '\r' => "&#13;",
            '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}' => {
                escaped.push(character);
                continue;
            }
            _ => return Err(DaemonError::InvalidArguments),
        };
        escaped.push_str(entity);
    }
    Ok(escaped)
}
