//! Process-tree traversal for descendant process-group termination and per-host process image
//! resolution for orphan reconciliation.
use omb_store::HostKind;
use rustix::process::Pid;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

/// Upper bound of one `/bin/ps -ax -o pid=,ppid=,pgid=` snapshot during stop or reconciliation.
const PS_TREE_BUDGET: Duration = Duration::from_millis(500);

/// Parses `/bin/ps -ax -o pid=,ppid=,pgid=` output and recursively collects every `pgid` of
/// processes currently in `root_pid`'s descendant tree.
pub fn parse_descendant_pgids(ps_output: &str, root_pid: i32) -> BTreeSet<i32> {
    let mut children: HashMap<i32, Vec<(i32, i32)>> = HashMap::new();
    for line in ps_output.lines() {
        let mut cols = line.split_whitespace();
        let (Some(pid), Some(ppid), Some(pgid), None) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let (Ok(pid), Ok(ppid), Ok(pgid)) =
            (pid.parse::<i32>(), ppid.parse::<i32>(), pgid.parse::<i32>())
        else {
            continue;
        };
        if pid > 0 && pgid > 0 {
            children.entry(ppid).or_default().push((pid, pgid));
        }
    }
    let mut groups = BTreeSet::new();
    let mut visited = HashSet::from([root_pid]);
    let mut stack = vec![root_pid];
    while let Some(parent) = stack.pop() {
        if let Some(kids) = children.get(&parent) {
            for &(pid, pgid) in kids {
                if visited.insert(pid) {
                    groups.insert(pgid);
                    stack.push(pid);
                }
            }
        }
    }
    groups
}

/// Snapshots `/bin/ps -ax -o pid=,ppid=,pgid=`, recursively traverses `root_pid`'s descendant
/// tree, and merges every discovered `pgid` (excluding this process's own group) into `groups`.
/// Returns `true` when the snapshot succeeded; `false` means the caller must not claim confirmation.
pub async fn collect_descendant_pgids(root_pid: Pid, groups: &mut HashSet<Pid>) -> bool {
    let output = tokio::time::timeout(
        PS_TREE_BUDGET,
        tokio::process::Command::new("/bin/ps")
            .args(["-ax", "-o", "pid=,ppid=,pgid="])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let Ok(Ok(output)) = output else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let Ok(text) = String::from_utf8(output.stdout) else {
        return false;
    };
    let own_pgid = rustix::process::getpgid(None).ok();
    for raw in parse_descendant_pgids(&text, root_pid.as_raw_nonzero().get()) {
        if let Some(pgid) = Pid::from_raw(raw)
            && Some(pgid) != own_pgid
        {
            groups.insert(pgid);
        }
    }
    true
}

/// True when every process group in `groups` returns `ESRCH`.
pub fn all_groups_gone(groups: &HashSet<Pid>) -> bool {
    groups
        .iter()
        .all(|&pgid| rustix::process::test_kill_process_group(pgid) == Err(rustix::io::Errno::SRCH))
}

fn dsh_app_bundle_image(binary: &Path) -> Option<PathBuf> {
    let suffix = ["dsh", "bin", "cli", "runtime", "Resources", "Contents"];
    let mut cursor = binary;
    for expected in suffix {
        if cursor.file_name().and_then(|name| name.to_str()) != Some(expected) {
            return None;
        }
        if expected == "Contents" {
            let candidate = cursor.join("MacOS/DeepSeek Harness");
            return std::fs::canonicalize(candidate).ok();
        }
        cursor = cursor.parent()?;
    }
    None
}

/// The canonical process image path expected in `/bin/ps -o comm= -p <pgid>` for a configured
/// host binary. For `dsh`, a binary at `.../Contents/Resources/runtime/cli/bin/dsh` resolves to
/// `.../Contents/MacOS/DeepSeek Harness` when that executable exists; all other cases resolve to
/// the canonical path of `binary`.
pub fn expected_process_image(host: HostKind, binary: &Path) -> Option<PathBuf> {
    if host == HostKind::Dsh
        && let Some(app_image) = dsh_app_bundle_image(binary).or_else(|| {
            std::fs::canonicalize(binary)
                .ok()
                .and_then(|real| dsh_app_bundle_image(&real))
        })
    {
        return Some(app_image);
    }
    std::fs::canonicalize(binary).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::tests::temp;

    #[test]
    fn parse_descendant_pgids_walks_multi_level_trees_and_ignores_unrelated_or_cycles() {
        let ps = "\
  100    1  100
  101  100  100
  102  100  102
  103  102  103
  104  103  102
  200    1  200
  201  200  201
  300  301  300
  301  300  301
  bad line
  -1   100   50
";
        assert_eq!(
            parse_descendant_pgids(ps, 100),
            BTreeSet::from([100, 102, 103])
        );
        assert_eq!(parse_descendant_pgids(ps, 200), BTreeSet::from([201]));
        assert_eq!(parse_descendant_pgids(ps, 300), BTreeSet::from([301]));
        assert!(parse_descendant_pgids(ps, 999).is_empty());
    }

    #[test]
    fn expected_process_image_resolves_dsh_app_bundle_and_falls_back_otherwise() {
        let root = temp("dsh-image");
        let app = root.join("DeepSeek Harness.app");
        let cli = app.join("Contents/Resources/runtime/cli/bin/dsh");
        let macos = app.join("Contents/MacOS/DeepSeek Harness");
        std::fs::create_dir_all(cli.parent().unwrap()).unwrap();
        std::fs::create_dir_all(macos.parent().unwrap()).unwrap();
        std::fs::write(&cli, b"#!/bin/sh\n").unwrap();
        std::fs::write(&macos, b"binary").unwrap();
        let link = root.join("dsh-link");
        std::os::unix::fs::symlink(&cli, &link).unwrap();

        let real_macos = std::fs::canonicalize(&macos).unwrap();
        let real_cli = std::fs::canonicalize(&cli).unwrap();
        assert_eq!(
            expected_process_image(HostKind::Dsh, &cli),
            Some(real_macos.clone())
        );
        assert_eq!(
            expected_process_image(HostKind::Dsh, &link),
            Some(real_macos)
        );
        // Non-dsh hosts always resolve to the configured binary itself.
        assert_eq!(
            expected_process_image(HostKind::Crabcode, &cli),
            Some(real_cli.clone())
        );
        assert_eq!(
            expected_process_image(HostKind::Agy, &cli),
            Some(real_cli.clone())
        );
        let agy_bin = root.join("agy");
        std::fs::write(&agy_bin, b"macho").unwrap();
        let agy_link = root.join("agy-link");
        std::os::unix::fs::symlink(&agy_bin, &agy_link).unwrap();
        assert_eq!(
            expected_process_image(HostKind::Agy, &agy_link),
            Some(std::fs::canonicalize(&agy_bin).unwrap())
        );
        // When `Contents/MacOS/DeepSeek Harness` is absent, dsh falls back to canonicalized binary.
        std::fs::remove_file(&macos).unwrap();
        assert_eq!(expected_process_image(HostKind::Dsh, &cli), Some(real_cli));
        // Standalone fixture binary outside an app bundle resolves to itself.
        let fixture = root.join("fake-dsh-acp");
        std::fs::write(&fixture, b"fixture").unwrap();
        assert_eq!(
            expected_process_image(HostKind::Dsh, &fixture),
            Some(std::fs::canonicalize(&fixture).unwrap())
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
