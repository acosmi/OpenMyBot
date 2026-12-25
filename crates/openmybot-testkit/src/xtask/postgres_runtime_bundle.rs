//! Reproducible PostgreSQL 17.11 runtime sidecar bundle producer (spec revision R485).
//!
//! Builds the pristine verified PGDG source with the fixed Command Line Tools, keeps only what
//! the Desktop sidecar executes or what those programs load (`bin/{postgres,initdb,pg_ctl}`, the
//! libpq they link, the server modules and `share/postgresql`), makes every Mach-O relocatable,
//! signs it, and only then hashes the signed files into the consumer's manifest format. A small
//! build record goes to stdout; configure/make output goes to `<work>/build.log`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Cursor, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use rustix::fs::{Mode, OFlags};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::postgres_maintenance::build::{
    FIXED_DEVELOPER_DIR, macho_file, runtime_library_file, validate_loader,
};
use crate::postgres_maintenance::{parse_options, take};

const PREFIX: &str = "/wrokbot-runtime-v1";
const COMPILER: &str = "/Library/Developer/CommandLineTools/usr/bin/clang";
// The one minimum-macOS input. Provisional until the owner declares the release minimum; 26.0 is
// the lowest macOS major version this bundle has been built and verified on (macOS 26.6.2 arm64).
pub(crate) const DEPLOYMENT_TARGET: &str = "26.0";
const CFLAGS: &str = "-O2 -g0 -fstack-protector-strong";
const LDFLAGS: &str = "-Wl,-headerpad_max_install_names";
const CONFIGURE_ARGV: [&str; 9] = [
    "--without-icu",
    "--without-readline",
    "--without-zlib",
    "--without-openssl",
    "--without-gssapi",
    "--without-ldap",
    "--without-libxml",
    "--without-libxslt",
    "--prefix=/wrokbot-runtime-v1",
];
const PROGRAMS: [&str; 3] = ["postgres", "initdb", "pg_ctl"];
// Consumer limits: manifest 1 MiB, 8192 files, 2 GiB, 16384 entries including the manifest.
const MANIFEST_MAX_BYTES: usize = 1024 * 1024;
const BUNDLE_MAX_FILES: usize = 8192;
const BUNDLE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const BUNDLE_MAX_ENTRIES: usize = 16_384;
// An ad-hoc signature has no Team ID, so hardened-runtime library validation would refuse the
// bundle's own libpq and server modules. Local ad-hoc builds alone get this exception, as the
// existing ad-hoc Engine fixture does; a real identity signs every file with one Team ID.
const ADHOC_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.cs.disable-library-validation</key>
	<true/>
</dict>
</plist>
"#;

pub(super) fn run(root: &Path, args: &[String]) -> Result<()> {
    let mut options = parse_options(args)?;
    let source = take(&mut options, "source")?;
    let work = take(&mut options, "work")?;
    let out = take(&mut options, "out")?;
    let identity = options.remove("identity").unwrap_or_else(|| "-".to_owned());
    if !options.is_empty() {
        bail!("postgres bundle: unknown option");
    }
    check_identity(&identity)?;
    if work.starts_with(&out) || out.starts_with(&work) {
        bail!("postgres bundle: --work and --out must not overlap");
    }
    let pin = super::source_pin(root)?;
    // Verify and extract the same bounded bytes.
    let file = rustix::fs::open(&source, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())
        .with_context(|| format!("open {}", source.display()))?;
    let file = File::from(file);
    if !file.metadata()?.is_file() {
        bail!("PostgreSQL source archive must be a regular file");
    }
    let mut archive = Vec::new();
    file.take(pin.size_bytes + 1)
        .read_to_end(&mut archive)
        .with_context(|| format!("read {}", source.display()))?;
    if archive.len() as u64 != pin.size_bytes {
        bail!(
            "PostgreSQL source size mismatch: expected {}, got {}",
            pin.size_bytes,
            archive.len()
        );
    }
    if format!("{:x}", Sha256::digest(&archive)) != pin.sha256 {
        bail!("PostgreSQL source sha256 does not match the pinned archive");
    }
    super::verify_archive(archive.as_slice())?;

    let mkdir = |path: &Path| -> Result<()> {
        fs::create_dir(path).with_context(|| format!("create new {}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        Ok(())
    };
    mkdir(&work)?;
    mkdir(&out)?;
    let out = fs::canonicalize(&out)?;
    tar::Archive::new(GzDecoder::new(Cursor::new(archive)))
        .unpack(&work)
        .context("unpack PostgreSQL source")?;
    // An in-tree build keeps every compiler-visible path relative, so the work directory's
    // location does not reach the binaries.
    let src = work.join(super::SOURCE_ROOT);
    let stage = work.join("stage");
    let log = File::create(work.join("build.log"))?;
    // The direct compiler does not consult xcrun, so the SDK xcrun selects is passed explicitly.
    let sdkroot = text(tool("/usr/bin/xcrun", &work).arg("--show-sdk-path"))?
        .trim_end()
        .to_owned();
    let logged = |command: &mut Command, step: &str| -> Result<()> {
        let status = command
            .stdout(log.try_clone()?)
            .stderr(log.try_clone()?)
            .status()
            .with_context(|| format!("run {step}"))?;
        if !status.success() {
            bail!("postgres bundle: {step} failed with {status}; see build.log");
        }
        Ok(())
    };
    logged(
        tool("/bin/sh", &src)
            .env("SDKROOT", &sdkroot)
            .arg("./configure")
            .args(CONFIGURE_ARGV),
        "configure",
    )?;
    logged(
        tool("/usr/bin/make", &src)
            .env("SDKROOT", &sdkroot)
            .arg("-j3"),
        "make",
    )?;
    logged(
        tool("/usr/bin/make", &src)
            .env("SDKROOT", &sdkroot)
            .arg("install")
            .arg(format!("DESTDIR={}", stage.display())),
        "make install",
    )?;

    let installed = stage.join(PREFIX.trim_start_matches('/'));
    let copy = |from: &Path, to: &Path| -> Result<()> {
        fs::copy(from, to).with_context(|| format!("copy {}", from.display()))?;
        Ok(())
    };
    for directory in ["bin", "lib", "lib/postgresql", "share", "share/postgresql"] {
        mkdir(&out.join(directory))?;
    }
    for program in PROGRAMS {
        copy(
            &installed.join("bin").join(program),
            &out.join("bin").join(program),
        )?;
    }
    // initdb links libpq; the installed name is a symlink chain that fs::copy resolves.
    copy(
        &installed.join("lib/libpq.5.dylib"),
        &out.join("lib/libpq.5.dylib"),
    )?;
    for entry in fs::read_dir(installed.join("lib/postgresql"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() && runtime_library_file(&entry.path())? {
            copy(
                &entry.path(),
                &out.join("lib/postgresql").join(entry.file_name()),
            )?;
        }
    }
    // zic installs timezone aliases as links; the consumer requires independent regular files.
    let share = installed.join("share/postgresql");
    for entry in walkdir::WalkDir::new(&share)
        .follow_links(true)
        .min_depth(1)
    {
        let entry = entry?;
        let target = out
            .join("share/postgresql")
            .join(entry.path().strip_prefix(&share)?);
        if entry.file_type().is_dir() {
            mkdir(&target)?;
        } else {
            copy(entry.path(), &target)?;
        }
    }
    let entitlements = work.join("adhoc.entitlements");
    fs::write(&entitlements, ADHOC_ENTITLEMENTS)?;
    let mut files = BTreeMap::new();
    let mut machos = Vec::new();
    let (mut entries, mut bytes) = (1_usize, 0_u64);
    for entry in walkdir::WalkDir::new(&out).min_depth(1).sort_by_file_name() {
        let entry = entry?;
        entries += 1;
        if entry.file_type().is_dir() {
            continue;
        }
        let path = entry.path();
        let relative = path
            .strip_prefix(&out)?
            .to_str()
            .context("non-UTF-8 bundle path")?
            .to_owned();
        if macho_file(path)? {
            let libraries = text(tool("/usr/bin/otool", &out).arg("-L").arg(path))?;
            let rewrite = loader_rewrite(&relative, &libraries)?;
            if !rewrite.is_empty() {
                text(
                    tool("/usr/bin/install_name_tool", &out)
                        .args(&rewrite)
                        .arg(path),
                )?;
            }
            let unsigned = sha256(path)?;
            text(
                tool("/usr/bin/codesign", &out)
                    .args(sign_args(&identity, &relative, &entitlements))
                    .arg(path),
            )?;
            text(
                tool("/usr/bin/codesign", &out)
                    .args(["--verify", "--strict"])
                    .arg(path),
            )?;
            validate_loader(
                &out,
                path,
                &text(tool("/usr/bin/otool", &out).arg("-L").arg(path))?,
                &text(tool("/usr/bin/otool", &out).arg("-l").arg(path))?,
            )?;
            let details = checked(
                tool("/usr/bin/codesign", &out)
                    .args(["-d", "--verbose=2"])
                    .arg(path),
            )?;
            let codesign = String::from_utf8(details.stderr)?
                .lines()
                .filter(|line| !line.starts_with("Executable="))
                .map(str::to_owned)
                .collect::<Vec<_>>();
            machos.push(json!({
                "path": relative,
                "unsigned_sha256": unsigned,
                "signed_sha256": sha256(path)?,
                "codesign": codesign,
            }));
        }
        // Relocation can replace a Mach-O and change its permissions.
        let mode = if relative.starts_with("bin/") {
            0o755
        } else {
            0o644
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        bytes += fs::metadata(path)?.len();
        files.insert(relative, sha256(path)?);
    }
    if files.len() > BUNDLE_MAX_FILES || bytes > BUNDLE_MAX_BYTES || entries > BUNDLE_MAX_ENTRIES {
        bail!("postgres bundle exceeds the consumer limits");
    }
    let manifest = serde_json::to_vec_pretty(&manifest(&identity, pin.release_epoch, files))?;
    if manifest.len() > MANIFEST_MAX_BYTES {
        bail!("postgres bundle manifest exceeds 1 MiB");
    }
    let manifest_path = out.join("manifest.json");
    fs::write(&manifest_path, &manifest)?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644))?;

    let first_line = |command: &mut Command| -> Result<String> {
        Ok(text(command)?.lines().next().unwrap_or_default().to_owned())
    };
    let record = json!({
        "schema": "wrokbot-postgres-runtime-bundle-build-record",
        "schema_version": 1,
        "postgresql_version": pin.version,
        "source_archive_bytes": pin.size_bytes,
        "source_archive_sha256": pin.sha256,
        "toolchain": {
            "developer_dir": FIXED_DEVELOPER_DIR,
            "compiler": first_line(tool(COMPILER, &out).arg("--version"))?,
            "sdkroot": sdkroot,
            "sdk_version": first_line(tool("/usr/bin/xcrun", &out).arg("--show-sdk-version"))?,
            "make": first_line(tool("/usr/bin/make", &out).arg("--version"))?,
            "deployment_target": DEPLOYMENT_TARGET,
            "cflags": CFLAGS,
            "ldflags": LDFLAGS,
            "configure_argv": CONFIGURE_ARGV,
        },
        "signing_identity": identity,
        "signing_mode": if identity == "-" { "adhoc" } else { "identity" },
        "manifest_sha256": format!("{:x}", Sha256::digest(&manifest)),
        "macho": machos,
    });
    println!("{}", serde_json::to_string_pretty(&record)?);
    Ok(())
}

/// The consumer's reviewed-identity rule: printable, at most 256 bytes, no prohibited mark.
fn check_identity(identity: &str) -> Result<()> {
    let lower = identity.to_ascii_lowercase();
    if identity.is_empty()
        || identity.len() > 256
        || !identity
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
        || ["openbot", "copilotkit", "codex", "openai", "grok", "xai"]
            .iter()
            .any(|mark| lower.contains(mark))
    {
        bail!("postgres bundle: signing identity is not acceptable to the sidecar consumer");
    }
    Ok(())
}

/// `codesign` arguments for one bundle file. Only ad-hoc programs carry the entitlement file; a
/// real identity signs every file with a trusted timestamp and no entitlements at all.
fn sign_args(identity: &str, relative: &str, entitlements: &Path) -> Vec<OsString> {
    let mut args = ["--sign", identity, "--force", "--options", "runtime"]
        .map(OsString::from)
        .to_vec();
    if identity == "-" {
        args.push("--timestamp=none".into());
        if relative.starts_with("bin/") {
            args.extend(["--entitlements".into(), entitlements.into()]);
        }
    } else {
        args.push("--timestamp".into());
    }
    args
}

/// `install_name_tool` arguments that move one file's install-prefix imports to `@rpath` and
/// add the one rpath, relative to the file itself, that reaches the bundle's `lib`.
fn loader_rewrite(relative: &str, libraries: &str) -> Result<Vec<String>> {
    let prefix = format!("{PREFIX}/lib/");
    let mut args = Vec::new();
    for line in libraries.lines().skip(1) {
        let library = line
            .split_whitespace()
            .next()
            .context("empty otool library line")?;
        let Some(name) = library.strip_prefix(&prefix) else {
            continue;
        };
        if relative == format!("lib/{name}") {
            args.extend(["-id".to_owned(), format!("@rpath/{name}")]);
        } else {
            args.extend([
                "-change".to_owned(),
                library.to_owned(),
                format!("@rpath/{name}"),
            ]);
        }
    }
    if !args.is_empty() {
        let up = "../".repeat(relative.matches('/').count());
        args.extend(["-add_rpath".to_owned(), format!("@loader_path/{up}lib")]);
    }
    Ok(args)
}

fn manifest(identity: &str, release_epoch: u64, files: BTreeMap<String, String>) -> Value {
    json!({
        "schema": "openbot-postgres-sidecar-bundle",
        "schema_version": 1,
        "platform": "macos",
        "arch": std::env::consts::ARCH,
        "postgresql_version": "17.11",
        "source_archive_sha256": "5367f6fb2ec97efe1eb2e0c7926bb33438e51b0bd3a9733b88498056a7dc9a7e",
        "release_epoch": release_epoch,
        "minimum_compatible_core": env!("CARGO_PKG_VERSION"),
        "signing_identity": identity,
        "programs": {
            "postgres": "bin/postgres",
            "initdb": "bin/initdb",
            "pg_ctl": "bin/pg_ctl",
        },
        "files": files,
    })
}

/// A command under the fixed Command Line Tools and a closed environment.
fn tool(program: &str, cwd: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(cwd)
        .env_clear()
        .env("DEVELOPER_DIR", FIXED_DEVELOPER_DIR)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .env("CC", COMPILER)
        .env("MACOSX_DEPLOYMENT_TARGET", DEPLOYMENT_TARGET)
        .env("CFLAGS", CFLAGS)
        .env("LDFLAGS", LDFLAGS)
        .env("ZERO_AR_DATE", "1")
        .stdin(Stdio::null());
    command
}

fn checked(command: &mut Command) -> Result<Output> {
    let output = command.output().context("spawn build tool")?;
    if !output.status.success() {
        bail!(
            "postgres bundle: {:?} failed with {}: {}",
            command.get_program(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(output)
}

fn text(command: &mut Command) -> Result<String> {
    Ok(String::from_utf8(checked(command)?.stdout)?)
}

fn sha256(path: &Path) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(fs::read(path)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_rule_matches_the_sidecar_consumer() {
        for accepted in ["-", "Developer ID Application: Example Corp (ABCDE12345)"] {
            assert!(check_identity(accepted).is_ok(), "{accepted}");
        }
        for rejected in [
            String::new(),
            "x".repeat(257),
            "tab\tname".to_owned(),
            "Developer ID Application: OpenBot".to_owned(),
            "xAI signer".to_owned(),
        ] {
            assert!(check_identity(&rejected).is_err(), "{rejected}");
        }
    }

    #[test]
    fn only_adhoc_programs_are_signed_with_entitlements() {
        let entitlements = Path::new("/work/adhoc.entitlements");
        let identity = "Developer ID Application: Example Corp (ABCDE12345)";
        for relative in ["bin/postgres", "bin/initdb", "lib/libpq.5.dylib"] {
            let args = sign_args(identity, relative, entitlements);
            assert!(
                !args.iter().any(|arg| arg == "--entitlements"),
                "{relative}"
            );
            assert!(
                !args
                    .iter()
                    .any(|arg| arg.as_os_str() == entitlements.as_os_str())
            );
            assert!(args.iter().any(|arg| arg == "--timestamp"));
        }
        let adhoc = sign_args("-", "bin/initdb", entitlements);
        assert!(adhoc.iter().any(|arg| arg == "--entitlements"));
        assert!(adhoc.iter().any(|arg| arg == "--timestamp=none"));
        assert!(
            !sign_args("-", "lib/libpq.5.dylib", entitlements)
                .iter()
                .any(|arg| arg == "--entitlements")
        );
    }

    #[test]
    fn loader_rewrite_moves_prefix_imports_to_one_relative_rpath() {
        let initdb = "bin/initdb:\n\t/wrokbot-runtime-v1/lib/libpq.5.dylib (compatibility version 5.0.0)\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n";
        assert_eq!(
            loader_rewrite("bin/initdb", initdb).unwrap(),
            [
                "-change",
                "/wrokbot-runtime-v1/lib/libpq.5.dylib",
                "@rpath/libpq.5.dylib",
                "-add_rpath",
                "@loader_path/../lib",
            ]
        );
        let libpq = "lib/libpq.5.dylib:\n\t/wrokbot-runtime-v1/lib/libpq.5.dylib (compatibility version 5.0.0)\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n";
        assert_eq!(
            loader_rewrite("lib/libpq.5.dylib", libpq).unwrap(),
            [
                "-id",
                "@rpath/libpq.5.dylib",
                "-add_rpath",
                "@loader_path/../lib"
            ]
        );
        let receiver = "lib/postgresql/libpqwalreceiver.dylib:\n\t/wrokbot-runtime-v1/lib/libpq.5.dylib (compatibility version 5.0.0)\n";
        assert_eq!(
            loader_rewrite("lib/postgresql/libpqwalreceiver.dylib", receiver).unwrap()[3..],
            ["-add_rpath", "@loader_path/../../lib"]
        );
        let server = "bin/postgres:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n";
        assert!(loader_rewrite("bin/postgres", server).unwrap().is_empty());
    }

    #[test]
    fn manifest_keys_and_constants_match_the_sidecar_consumer() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap();
        let consumer =
            fs::read_to_string(root.join("crates/openmybot-desktop/src/postgres_sidecar.rs"))
                .unwrap();
        let fields = |name: &str| {
            let body = consumer
                .split(&format!("struct {name} {{\n"))
                .nth(1)
                .unwrap()
                .split("\n}")
                .next()
                .unwrap();
            body.lines()
                .map(|line| line.trim().split(':').next().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let mut files = BTreeMap::new();
        files.insert("bin/postgres".to_owned(), "0".repeat(64));
        let epoch = super::super::source_pin(root).unwrap().release_epoch;
        let value = manifest("-", epoch, files);
        let mut keys = value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let mut expected = fields("PostgresBundleManifest");
        keys.sort();
        expected.sort();
        assert_eq!(keys, expected);
        let mut programs = value["programs"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let mut expected = fields("PostgresPrograms");
        programs.sort();
        expected.sort();
        assert_eq!(programs, expected);
        assert!(
            consumer.contains("const MANIFEST_SCHEMA: &str = \"openbot-postgres-sidecar-bundle\";")
        );
        assert!(consumer.contains("const MANIFEST_SCHEMA_VERSION: u64 = 1;"));
        assert!(consumer.contains(&format!(
            "pub const POSTGRES_VERSION: &str = \"{}\";",
            value["postgresql_version"].as_str().unwrap()
        )));
        assert!(consumer.contains(value["source_archive_sha256"].as_str().unwrap()));
        assert!(
            consumer.contains("manifest.release_epoch != ENGINE_RELEASE_EPOCH"),
            "the sidecar must keep binding the manifest epoch to the runtime epoch"
        );
    }
}
