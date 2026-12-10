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
