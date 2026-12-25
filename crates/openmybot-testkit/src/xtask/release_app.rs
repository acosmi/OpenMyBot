//! `cargo xtask release app | all`: assemble `Wrok Bot.app` from a release root and a built
//! launcher, and chain the signing, notarization and check steps in the spec revision R485
//! section 16.2 order: components before any digest, the outer app last, then notarize.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use walkdir::WalkDir;

use crate::postgres_source::DEPLOYMENT_TARGET;
use crate::release_check;
use crate::release_sign::{self, Identity, Options};

pub(crate) const APP_BUNDLE: &str = "Wrok Bot.app";
pub(crate) const EXECUTABLE: &str = "wrok-bot";
const ICON: &str = "wrok-bot.icns";
const BUNDLE_IDENTIFIER: &str = "com.acosmi.wrokbot";
const BUNDLE_NAME: &str = "Wrok Bot";

pub(crate) struct AppInput {
    pub(crate) root: PathBuf,
    pub(crate) launcher: PathBuf,
    pub(crate) out: PathBuf,
    pub(crate) version: String,
}

impl AppInput {
    fn take(options: &mut Options) -> Result<Self> {
        let root = release_sign::existing(&options.required("root")?)?;
        let launcher = release_sign::existing(&options.required("launcher")?)?;
        let out = PathBuf::from(options.required("out")?);
        if !out.is_absolute() {
            bail!("release_absolute_path_required: --out");
        }
        if !launcher.is_file() {
            bail!("release_app_inputs_invalid: --launcher must be a file");
        }
        // The bundle version is the release's own core version, which the launcher checks
        // against its build; there is no separate version input.
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("wrok-bot-release.json"))?)
                .context("parse the release root manifest")?;
        let version = manifest
            .get("core_version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let fields: Vec<_> = version.split('.').collect();
        if fields.len() != 3
            || !fields
                .iter()
                .all(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
        {
            bail!("release_version_invalid: root manifest core_version must be MAJOR.MINOR.PATCH");
        }
        Ok(Self {
            root,
            launcher,
            out,
            version,
        })
    }
}

fn info_plist(version: &str) -> plist::Value {
    let mut values = plist::Dictionary::new();
    for (key, value) in [
        ("CFBundleExecutable", EXECUTABLE),
        ("CFBundleIconFile", ICON),
        ("CFBundleIdentifier", BUNDLE_IDENTIFIER),
        ("CFBundleInfoDictionaryVersion", "6.0"),
        ("CFBundleName", BUNDLE_NAME),
        ("CFBundlePackageType", "APPL"),
        ("CFBundleShortVersionString", version),
        ("CFBundleVersion", version),
        ("LSMinimumSystemVersion", DEPLOYMENT_TARGET),
    ] {
        values.insert(key.to_owned(), plist::Value::String(value.to_owned()));
    }
    plist::Value::Dictionary(values)
}

/// `Contents/{MacOS/wrok-bot, Resources/<release root>, Resources/wrok-bot.icns, Info.plist}`.
/// The release root is copied byte for byte with its modes, so its outer digest still holds.
pub(crate) fn assemble(workspace: &Path, input: &AppInput) -> Result<PathBuf> {
    let app = input.out.join(APP_BUNDLE);
    if fs::symlink_metadata(&app).is_ok() {
        bail!("{} already exists", app.display());
    }
    let contents = app.join("Contents");
    let resources = contents.join("Resources");
    fs::create_dir_all(contents.join("MacOS"))?;
    let executable = contents.join("MacOS").join(EXECUTABLE);
    fs::copy(&input.launcher, &executable)?;
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))?;
    for entry in WalkDir::new(&input.root)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry?;
        let target = resources.join(entry.path().strip_prefix(&input.root)?);
        let file_type = entry.file_type();
        if file_type.is_dir() {
            fs::create_dir_all(&target)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), &target)?;
        } else {
            bail!(
                "release root entry {} is not a file or directory",
                entry.path().display()
            );
        }
        fs::set_permissions(&target, entry.metadata()?.permissions())?;
    }
    let icon = workspace.join("crates/openmybot-desktop/icons").join(ICON);
    fs::copy(&icon, resources.join(ICON)).with_context(|| format!("copy {}", icon.display()))?;
    fs::set_permissions(resources.join(ICON), fs::Permissions::from_mode(0o644))?;
    info_plist(&input.version).to_file_xml(contents.join("Info.plist"))?;
    Ok(app)
}

pub(crate) fn run(workspace: &Path, args: &[String]) -> Result<()> {
    let mut options = Options::parse(args, &[])?;
    let input = AppInput::take(&mut options)?;
    options.finish()?;
    let app = assemble(workspace, &input)?;
    println!("release app: assembled {}", app.display());
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// The root's components were signed before its manifests were digested; only verify here.
    VerifyComponents,
    App,
    SignApp,
    Notarize,
    Check,
}

/// Ad-hoc signing is a development build: it is never submitted for notarization.
fn plan(identity: &Identity) -> Vec<Step> {
    let mut steps = vec![Step::VerifyComponents, Step::App, Step::SignApp];
    if *identity != Identity::AdHoc {
        steps.push(Step::Notarize);
    }
    steps.push(Step::Check);
    steps
}

/// `release all` over a release root built from already signed components (`release
/// sign-components` before the root digest). Every intermediate product lands under `--out`.
pub(crate) fn run_all(workspace: &Path, args: &[String]) -> Result<()> {
    let mut options = Options::parse(args, &["dry-run-notarize"])?;
    let input = AppInput::take(&mut options)?;
    let identity = Identity::parse(&options.optional("identity")?.unwrap_or_else(|| "-".into()))?;
    let entitlements = options
        .optional("entitlements")?
        .map(|value| release_sign::existing(&value))
        .transpose()?;
    let profile = options
        .optional("keychain-profile")?
        .map(|value| release_sign::keychain_profile(&value))
        .transpose()?;
    let expect_team = options.optional("expect-team")?;
    let dry_run = options.flag("dry-run-notarize");
    options.finish()?;
    let profile = match (&identity, profile) {
        (Identity::AdHoc, None) => String::new(),
        (Identity::AdHoc, Some(_)) => bail!("ad-hoc identity `-` is never notarized"),
        (Identity::Named(_) | Identity::CertFingerprint(_), Some(profile)) => profile,
        (Identity::Named(_) | Identity::CertFingerprint(_), None) => {
            bail!("release_option_missing: --keychain-profile")
        }
    };
    fs::create_dir_all(&input.out)?;
    let app = input.out.join(APP_BUNDLE);
    for step in plan(&identity) {
        println!("release all: {step:?}");
        match step {
            Step::VerifyComponents => {
                release_sign::sign_components(std::slice::from_ref(&input.root), &identity, true)
                    .map(drop)?
            }
            Step::App => assemble(workspace, &input).map(drop)?,
            Step::SignApp => release_sign::sign_app(&app, &identity, entitlements.as_deref())?,
            Step::Notarize => {
                release_sign::notarize(&app, &profile, &input.out.join("notarize"), dry_run)?
            }
            Step::Check => release_check::check(&app, expect_team.as_deref(), &input.out)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release_sign::tests::temp_dir;

    #[test]
    fn components_precede_assembly_and_the_outer_app_is_signed_last() {
        assert_eq!(
            plan(&Identity::Named("Developer ID Application: X (T)".into())),
            [
                Step::VerifyComponents,
                Step::App,
                Step::SignApp,
                Step::Notarize,
                Step::Check
            ]
        );
        assert_eq!(
            plan(&Identity::CertFingerprint(
                "0123456789ABCDEF0123456789ABCDEF01234567".into()
            )),
            [
                Step::VerifyComponents,
                Step::App,
                Step::SignApp,
                Step::Notarize,
                Step::Check
            ]
        );
        assert_eq!(
            plan(&Identity::AdHoc),
            [
                Step::VerifyComponents,
                Step::App,
                Step::SignApp,
                Step::Check
            ]
        );
    }

    #[test]
    fn info_plist_has_exactly_the_required_keys() {
        let plist = info_plist("0.1.0");
        let dict = plist.as_dictionary().unwrap();
        let keys: Vec<_> = dict.keys().cloned().collect();
        assert_eq!(
            keys,
            [
                "CFBundleExecutable",
                "CFBundleIconFile",
                "CFBundleIdentifier",
                "CFBundleInfoDictionaryVersion",
                "CFBundleName",
                "CFBundlePackageType",
                "CFBundleShortVersionString",
                "CFBundleVersion",
                "LSMinimumSystemVersion",
            ]
        );
        assert_eq!(
            dict.get("LSMinimumSystemVersion")
                .and_then(plist::Value::as_string),
            Some(DEPLOYMENT_TARGET)
        );
    }

    #[test]
    fn app_layout_copies_root_launcher_icon_and_reuses_deployment_target() {
        let dir = temp_dir("app");
        let root = dir.join("root");
        fs::create_dir_all(root.join("postgres/bin")).unwrap();
        let manifest = br#"{"core_version":"0.1.0"}"#;
        fs::write(root.join("wrok-bot-release.json"), manifest).unwrap();
        fs::write(root.join("postgres/bin/postgres"), b"x").unwrap();
        fs::set_permissions(
            root.join("postgres/bin/postgres"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(dir.join("launcher"), b"launcher").unwrap();
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let args = vec![
            "--root".to_owned(),
            root.display().to_string(),
            "--launcher".to_owned(),
            dir.join("launcher").display().to_string(),
            "--out".to_owned(),
            dir.join("out").display().to_string(),
        ];
        let mut with_removed_flag = args.clone();
        with_removed_flag.extend(["--minimum-macos".to_owned(), "13.0".to_owned()]);
        let err = run(&workspace, &with_removed_flag).unwrap_err();
        assert!(
            err.to_string()
                .contains("release_option_unknown: --minimum-macos"),
            "{err}"
        );
        run(&workspace, &args).unwrap();
        let contents = dir.join("out").join(APP_BUNDLE).join("Contents");
        let mode = |path: &str| {
            fs::metadata(contents.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(
            fs::read(contents.join("MacOS/wrok-bot")).unwrap(),
            b"launcher"
        );
        assert_eq!(mode("MacOS/wrok-bot"), 0o755);
        assert_eq!(mode("Resources/postgres/bin/postgres"), 0o755);
        assert_eq!(
            fs::read(contents.join("Resources/wrok-bot-release.json")).unwrap(),
            manifest
        );
        assert!(contents.join("Resources/wrok-bot.icns").is_file());
        let written_plist = plist::Value::from_file(contents.join("Info.plist")).unwrap();
        assert_eq!(written_plist, info_plist("0.1.0"));
        assert_eq!(
            written_plist
                .as_dictionary()
                .and_then(|dict| dict.get("LSMinimumSystemVersion"))
                .and_then(plist::Value::as_string),
            Some(DEPLOYMENT_TARGET)
        );
        assert!(
            run(&workspace, &args).is_err(),
            "existing app is not overwritten"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
