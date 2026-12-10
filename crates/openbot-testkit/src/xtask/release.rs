//! `cargo xtask release <subcommand>`: macOS release root, app assembly, signing, notarization and
//! verification steps.

use std::path::Path;

use anyhow::{Result, bail};

#[cfg(target_os = "macos")]
use crate::{release_app, release_check, release_sign};

#[cfg(unix)]
#[path = "release_root.rs"]
mod release_root;
#[cfg(not(unix))]
mod release_root {
    pub(super) fn run(_root: &std::path::Path, _args: &[String]) -> anyhow::Result<()> {
        anyhow::bail!("release_root_platform_unsupported")
    }
}

pub(crate) fn run(root: &Path, args: &[String]) -> Result<()> {
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("root") => release_root::run(root, rest),
        #[cfg(target_os = "macos")]
        Some("sign-components") => release_sign::run_sign_components(rest),
        #[cfg(target_os = "macos")]
        Some("app") => release_app::run(root, rest),
        #[cfg(target_os = "macos")]
        Some("sign-app") => release_sign::run_sign_app(rest),
        #[cfg(target_os = "macos")]
        Some("notarize") => release_sign::run_notarize(rest),
        #[cfg(target_os = "macos")]
        Some("check") => release_check::run(rest),
        #[cfg(target_os = "macos")]
        Some("all") => release_app::run_all(root, rest),
        #[cfg(not(target_os = "macos"))]
        Some("sign-components" | "app" | "sign-app" | "notarize" | "check" | "all") => {
            bail!("release_platform_unsupported")
        }
        _ => bail!(
            "release_subcommand_unknown: expected one of: root, sign-components, app, sign-app, notarize, check, all"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_subcommands_dispatch_and_reject_unknown() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let err = run(&workspace, &[]).unwrap_err().to_string();
        assert!(err.contains("release_subcommand_unknown"), "{err}");
        let err = run(&workspace, &["unknown".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("release_subcommand_unknown"), "{err}");

        let root_err = run(&workspace, &["root".to_owned()])
            .unwrap_err()
            .to_string();
        #[cfg(unix)]
        assert!(
            root_err.contains("release_root_option_missing"),
            "{root_err}"
        );
        #[cfg(not(unix))]
        assert!(
            root_err.contains("release_root_platform_unsupported"),
            "{root_err}"
        );

        for (subcommand, expected) in [
            ("sign-components", "release_option_missing: --root-inputs"),
            ("app", "release_option_missing: --root"),
            ("sign-app", "release_option_missing: --app"),
            ("notarize", "release_option_missing: --keychain-profile"),
            ("check", "release_option_missing: --app"),
            ("all", "release_option_missing: --root"),
        ] {
            let err = run(&workspace, &[subcommand.to_owned()])
                .unwrap_err()
                .to_string();
            #[cfg(target_os = "macos")]
            assert!(err.contains(expected), "{subcommand}: {err}");
            #[cfg(not(target_os = "macos"))]
            {
                let _ = expected;
                assert!(
                    err.contains("release_platform_unsupported"),
                    "{subcommand}: {err}"
                );
            }
        }
    }
}
