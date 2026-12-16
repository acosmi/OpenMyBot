#!/usr/bin/env python3
"""Supply the current checkout's SDK fixture to the unchanged workspace test gate."""
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "crates/omb-channel-sdk"
BIN = "fake-channel-plugin"
KEY = "OMB_TEST_CHANNEL_PLUGIN"


def plain(path):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("unexpected link or reparse point in SDK fixture")
    return info


def executable(path):
    info = plain(path)
    if not (stat.S_ISREG(info.st_mode) and info.st_size and path.resolve(strict=True) == path
            and os.access(path, os.X_OK)):
        raise ValueError("SDK fixture must be a regular executable without symlinks")
    return info


def verify_alias(path, original):
    current = executable(path)
    if not os.path.samestat(original, current) or current.st_nlink != original.st_nlink:
        raise ValueError("SDK fixture identity or link count changed")


def checked_plugin(output, target, original):
    # Cargo's package-local CARGO_BIN_EXE_* doesn't reach the daemon. Use only
    # this build's binary, never a glob, a pre-existing target or a PATH lookup.
    rows = [json.loads(line) for line in output.splitlines()]
    finished, = [r for r in rows if r["reason"] == "build-finished"]
    if finished is not rows[-1] or finished["success"] is not True:
        raise ValueError("incomplete SDK fixture build")
    artifact, = [r for r in rows if r["reason"] == "compiler-artifact" and r.get("executable")]
    spec = artifact["target"]
    exe = Path(artifact["executable"])
    if not (
        Path(artifact["manifest_path"]) == SDK / "Cargo.toml"
        and Path(spec["src_path"]) == SDK / "src/bin/fake_channel_plugin.rs"
        and spec["name"] == BIN and spec["kind"] == ["bin"]
        and isinstance(artifact["features"], list) and "testkit" in artifact["features"]
        and artifact["profile"]["test"] is False and artifact["fresh"] is False
        and isinstance(artifact["filenames"], list)
        and all(isinstance(f, str) and f for f in artifact["filenames"])
        and artifact["executable"] in artifact["filenames"]
    ):
        raise ValueError("not a freshly built omb-channel-sdk testkit binary")

    name = BIN + (".exe" if os.name == "nt" else "")
    if exe != target / "debug" / name:
        # A native build.target can add the host triple to the output path.
        version = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
        host, = [s[6:] for s in version.splitlines() if s.startswith("host: ")]
        if exe.relative_to(target).parts != (host, "debug", name):
            raise ValueError("unexpected or cross-target SDK fixture")
    if not os.path.samestat(original, plain(target)):
        raise ValueError("fixture target replaced during build")
    for parent in exe.parents:
        if parent == target:
            break
        plain(parent)
    info = executable(exe)
    # Cargo can hard-link its public output to one file in this build's
    # adjacent deps directory. Never use deps to select the program.
    if info.st_nlink == 2:
        deps = exe.parent / "deps"
        plain(deps)
        pattern = r"fake_channel_plugin-[0-9a-f]{16}" + (r"\.exe" if os.name == "nt" else "")
        peer, = [p for p in deps.iterdir() if re.fullmatch(pattern, p.name)]
        verify_alias(peer, info)
    elif info.st_nlink != 1:
        raise ValueError("unexpected SDK fixture link count")
    # samestat alone compares only device/inode. Recheck the observed
    # link count too, so an additional alias can never be accepted as two.
    verify_alias(exe, info)
    if info.st_nlink == 2:
        verify_alias(peer, info)
    return str(exe)


def main():
    if len(sys.argv) != 1 or KEY in os.environ:
        sys.exit(f"workspace test takes no arguments; unset {KEY} before running")
    status = 0
    try:
        with tempfile.TemporaryDirectory(prefix="omb-channel-fixture-") as temp:
            target = Path(temp).resolve(strict=True)
            original = plain(target)
            build = subprocess.run(
                ["cargo", "build", "--locked", "-p", "omb-channel-sdk", "--features", "testkit",
                 "--bin", BIN, "--target-dir", str(target), "--message-format=json-render-diagnostics"],
                cwd=ROOT, stdout=subprocess.PIPE,
                env={**os.environ, "CARGO_TARGET_DIR": str(target), "CARGO_BUILD_BUILD_DIR": str(target)},
            )
            status = build.returncode
            if status == 0:
                plugin = checked_plugin(build.stdout, target, original)
                # Restore the caller's target settings (notably xtask's child
                # target). Only the test process tree receives the fixture path.
                test_env = {**os.environ, KEY: plugin}
                # Split debug information only for this workflow's Linux test
                # subprocess, never the SDK build or the caller's local profile.
                ref = test_env.get("GITHUB_REF")
                workflow = test_env.get("GITHUB_WORKFLOW_REF")
                if (
                    sys.platform == "linux"
                    and test_env.get("GITHUB_ACTIONS") == "true"
                    and test_env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
                    and test_env.get("GITHUB_WORKFLOW") == "CI"
                    and test_env.get("GITHUB_JOB") == "gates"
                    and ref
                    and workflow == f"acosmi/OpenMyBot/.github/workflows/ci.yml@{ref}"
                ):
                    test_env["CARGO_PROFILE_TEST_SPLIT_DEBUGINFO"] = "unpacked"
                status = subprocess.run(
                    ["cargo", "test", "--workspace", "--all-features", "--locked"],
                    cwd=ROOT, env=test_env,
                ).returncode
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"workspace test fixture: {error}", file=sys.stderr)
        return status or 1  # a cleanup failure must not mask Cargo's failure
    return status


if __name__ == "__main__":
    code = main()
    if code < 0 and os.name == "posix":
        # Propagate signal termination after the temporary target is gone.
        if -code != signal.SIGKILL:
            signal.signal(-code, signal.SIG_DFL)
        os.kill(os.getpid(), -code)
    sys.exit(code)
