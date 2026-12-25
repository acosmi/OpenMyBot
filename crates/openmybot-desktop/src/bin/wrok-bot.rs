//! macOS product entry. Help/version and release checks never start a GUI or a child process.

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("{code}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    eprintln!("wrok_bot_desktop_launcher_platform_unsupported");
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "macos")]
fn run() -> Result<(), String> {
    use openmybot_desktop::desktop_release::{
        DesktopReleaseError, TrustedDesktopReleaseDigest, VerifiedDesktopRelease,
        validate_product_context,
    };
    use openmybot_desktop::register_desktop_local_runtime;

    let args = parse_args(std::env::args_os().skip(1))?;
    match args.mode {
        Mode::Help => {
            println!(
                "Wrok Bot\n\nUsage: wrok-bot [--resource-root PATH] [--check-release]\n       wrok-bot --resource-root ABS --restore-request ABS\n       wrok-bot --help\n       wrok-bot --version\n\nRelease resources must match the reviewed digest bound into this core build.\n--check-release verifies resources without opening Keychain, PostgreSQL, or windows."
            );
            return Ok(());
        }
        Mode::Version => {
            println!("Wrok Bot {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Mode::Launch | Mode::Check | Mode::Restore => {}
    }
    let release_error = |error: DesktopReleaseError| {
        if args.mode == Mode::Restore {
            openmybot_desktop::recovery::DesktopRestoreError::EntryInvalid.to_string()
        } else {
            error.to_string()
        }
    };
    let expected = TrustedDesktopReleaseDigest::from_reviewed_build(option_env!(
        "WROK_BOT_DESKTOP_RELEASE_SHA256"
    ))
    .map_err(&release_error)?;
    let root = match args.resource_root {
        Some(root) => root,
        None => bundled_resource_root()?,
    };
    let release = VerifiedDesktopRelease::open(&root, expected).map_err(&release_error)?;
    if args.mode == Mode::Check {
        println!("wrok_bot_release_resources_verified");
        return Ok(());
    }
    let context = product_context();
    validate_product_context(&context).map_err(&release_error)?;
    if args.mode == Mode::Restore {
        use openmybot_desktop::recovery::DesktopRestoreError;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tauri::Manager;
        let app = tauri::Builder::default()
            .build(context)
            .map_err(|_| DesktopRestoreError::EntryInvalid.to_string())?;
        let actual = openmybot_infra::auth::single_user::desktop_local::CurrentOsUserAppDataRoot::from_current_os_user_app_data(
            app.path().app_data_dir().map_err(|_| DesktopRestoreError::EntryInvalid.to_string())?,
        ).map_err(|_| DesktopRestoreError::EntryInvalid.to_string())?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|_| DesktopRestoreError::IoFailure.to_string())?;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let completed = Arc::new(AtomicBool::new(false));
        let worker_completed = Arc::clone(&completed);
        let handle = app.handle().clone();
        let request = args.restore_request.expect("closed Restore arguments");
        let worker = runtime.spawn(async move {
            let result =
                openmybot_desktop::recovery::run_restore_request(release, &request, actual, || {
                    handle.clone()
                })
                .await;
            let _sent = sender.send(result);
            worker_completed.store(true, Ordering::Release);
            handle.exit(0);
        });
        app.run_return(move |_, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event
                && !completed.load(Ordering::Acquire)
            {
                api.prevent_exit();
            }
        });
        let result = runtime
            .block_on(async {
                let observed = receiver
                    .await
                    .map_err(|_| DesktopRestoreError::ClosureUnproven)?;
                worker
                    .await
                    .map_err(|_| DesktopRestoreError::ClosureUnproven)?;
                observed
            })
            .map_err(|error| error.to_string())?;
        println!("{}", result.as_str());
        return Ok(());
    }
    let config = release
        .into_runtime_config()
        .map_err(|error| error.to_string())?;
    register_desktop_local_runtime(tauri::Builder::default(), config)
        .map_err(|error| error.to_string())?
        .run(context)
        .map_err(|error| error.to_string())
}

#[cfg(target_os = "macos")]
fn product_context() -> tauri::Context<tauri::Wry> {
    tauri::generate_context!()
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Launch,
    Check,
    Restore,
    Help,
    Version,
}

#[cfg(target_os = "macos")]
struct Args {
    mode: Mode,
    resource_root: Option<std::path::PathBuf>,
    restore_request: Option<std::path::PathBuf>,
}

#[cfg(target_os = "macos")]
fn parse_args(args: impl IntoIterator<Item = std::ffi::OsString>) -> Result<Args, String> {
    let mut args = args.into_iter();
    let mut parsed = Args {
        mode: Mode::Launch,
        resource_root: None,
        restore_request: None,
    };
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "--version")
                if parsed.mode == Mode::Launch
                    && parsed.resource_root.is_none()
                    && parsed.restore_request.is_none() =>
            {
                parsed.mode = if arg == "--help" {
                    Mode::Help
                } else {
                    Mode::Version
                };
                if args.next().is_some() {
                    return Err("wrok_bot_arguments_invalid".to_owned());
                }
                return Ok(parsed);
            }
            Some("--check-release") if parsed.mode == Mode::Launch => parsed.mode = Mode::Check,
            Some("--restore-request")
                if parsed.restore_request.is_none() && parsed.mode == Mode::Launch =>
            {
                let path = args
                    .next()
                    .map(std::path::PathBuf::from)
                    .filter(|path| path.is_absolute())
                    .ok_or_else(|| "wrok_bot_arguments_invalid".to_owned())?;
                parsed.restore_request = Some(path);
                parsed.mode = Mode::Restore;
            }
            Some("--resource-root") if parsed.resource_root.is_none() => {
                let path = args
                    .next()
                    .map(std::path::PathBuf::from)
                    .filter(|path| path.is_absolute())
                    .ok_or_else(|| "wrok_bot_arguments_invalid".to_owned())?;
                parsed.resource_root = Some(path);
            }
            _ => return Err("wrok_bot_arguments_invalid".to_owned()),
        }
    }
    if parsed.mode == Mode::Restore && parsed.resource_root.is_none() {
        return Err("wrok_bot_arguments_invalid".to_owned());
    }
    Ok(parsed)
}

#[cfg(target_os = "macos")]
fn bundled_resource_root() -> Result<std::path::PathBuf, String> {
    let executable = std::env::current_exe()
        .map_err(|_| "wrok_bot_release_resource_root_unavailable".to_owned())?;
    let macos = executable
        .parent()
        .filter(|path| path.file_name().is_some_and(|name| name == "MacOS"));
    let contents = macos
        .and_then(std::path::Path::parent)
        .filter(|path| path.file_name().is_some_and(|name| name == "Contents"))
        .ok_or_else(|| "wrok_bot_release_resource_root_unavailable".to_owned())?;
    Ok(contents.join("Resources"))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn cli_is_closed_and_has_no_secret_or_runtime_identity_options() {
        for args in [
            vec!["--secret", "value"],
            vec!["--tenant", "x"],
            vec!["--help", "--check-release"],
            vec!["--resource-root", "relative"],
            vec!["--check-release", "--check-release"],
            vec!["--resource-root", "/absolute", "--resource-root", "/other"],
        ] {
            assert!(parse_args(args.into_iter().map(Into::into)).is_err());
        }
        assert_eq!(parse_args(["--help".into()]).unwrap().mode, Mode::Help);
        assert_eq!(
            parse_args(["--version".into()]).unwrap().mode,
            Mode::Version
        );
        assert_eq!(
            parse_args(["--check-release".into()]).unwrap().mode,
            Mode::Check
        );
        let args = parse_args([
            "--resource-root".into(),
            "/absolute".into(),
            "--check-release".into(),
        ])
        .unwrap();
        assert_eq!(args.mode, Mode::Check);
        assert_eq!(
            args.resource_root.unwrap(),
            std::path::Path::new("/absolute")
        );
    }

    #[test]
    fn cli_restore_requires_both_absolute_paths_and_excludes_other_modes() {
        let parsed = parse_args([
            "--restore-request".into(),
            "/request".into(),
            "--resource-root".into(),
            "/release".into(),
        ])
        .unwrap();
        assert_eq!(parsed.mode, Mode::Restore);
        assert_eq!(
            parsed.restore_request.as_deref(),
            Some(std::path::Path::new("/request"))
        );
        for args in [
            vec!["--restore-request"],
            vec!["--restore-request", "/request"],
            vec!["--restore-request", "relative"],
            vec!["--restore-request", "/a", "--restore-request", "/b"],
            vec!["--restore-request", "/a", "--check-release"],
            vec!["--check-release", "--restore-request", "/a"],
            vec!["--restore-request", "/a", "--help"],
        ] {
            assert!(parse_args(args.into_iter().map(Into::into)).is_err());
        }
    }

    #[test]
    fn generated_context_matches_reviewed_zero_window_product_config() {
        let context = product_context();
        let mut approved: tauri::Config =
            serde_json::from_str(include_str!("../../tauri.conf.json")).unwrap();
        approved.schema = None;
        assert_eq!(context.config(), &approved);
        openmybot_desktop::desktop_release::validate_product_context(&context).unwrap();
        assert!(context.config().app.windows.is_empty());
    }

    #[test]
    fn generated_authority_allows_only_local_main_structured_commands() {
        use tauri::ipc::Origin;
        let mut context = product_context();
        let authority = context.runtime_authority_mut();
        for command in [
            "openmybot_structured_events_open",
            "openmybot_structured_events_close",
        ] {
            assert!(
                authority
                    .resolve_access(command, "main", "main", &Origin::Local)
                    .is_some()
            );
            assert!(
                authority
                    .resolve_access(command, "other", "other", &Origin::Local)
                    .is_none()
            );
            let remote = Origin::Remote {
                url: "https://example.invalid/".parse().unwrap(),
            };
            assert!(
                authority
                    .resolve_access(command, "main", "main", &remote)
                    .is_none()
            );
        }
        for command in [
            "plugin:window|create",
            "plugin:app|exit",
            "plugin:event|listen",
            "unreviewed_command",
        ] {
            assert!(
                authority
                    .resolve_access(command, "main", "main", &Origin::Local)
                    .is_none()
            );
        }
    }
}
