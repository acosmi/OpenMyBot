"""Observe two existing CI shell steps, without changing their arguments or job limits."""
from collections import Counter, deque
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

STEPS = {"cargo clippy --workspace --all-targets --all-features -- -D warnings": "clippy",
         "python3 -I -B tools/test_workspace.py": "test"}
THRESHOLDS_MIB = (8192, 4096, 2048, 1024, 512)
PROC = Path("/proc")
LINKERS = {"rust-lld", "ld.lld", "lld", "ld", "ld.bfd", "ld.gold", "gold", "mold"}
KNOWN_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "overlay", "tmpfs", "ramfs", "zfs",
            "fuse", "fuseblk", "nfs", "nfs4", "cifs", "virtiofs", "9p"}


def emit(**fields):
    print("GATE_OBSERVE", json.dumps(fields, separators=(",", ":")), flush=True)


def read(path):
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def mounts():
    table = {}
    for row in read(PROC / "self/mountinfo").splitlines():
        left, _, right = row.partition(" - ")
        a, b = left.split(), right.split()
        if len(a) >= 5 and b:
            table[a[0]] = (a[3], Path(a[4]), b[0])
    return table


def volumes(paths, aliases):
    # Do not substitute a parent volume for a missing path or infer user/project quotas.
    table, fs, labels = mounts(), {}, {}
    for label, path in paths.items():
        labels[label] = None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                dev = os.fstat(fd).st_dev
                mid = re.search(r"^mnt_id:\s*(\d+)$", read(PROC / f"self/fdinfo/{fd}"), re.M)
                key = (dev, mid[1] if mid else None)
                kind = table.get(key[1], (None, None, None))[2]
                name = aliases.setdefault(key, "fs" + str(len(aliases)))
                if name not in fs:
                    v = os.fstatvfs(fd)
                    unit = v.f_frsize or v.f_bsize
                    fs[name] = {"type": kind if kind in KNOWN_FS else "unknown", "unit_bytes": unit,
                                "blocks": v.f_blocks, "free_blocks": v.f_bfree,
                                "used_blocks": v.f_blocks - v.f_bfree,
                                "avail_blocks": v.f_bavail, "avail_bytes": unit * v.f_bavail,
                                "inodes": v.f_files or None, "avail_inodes": v.f_favail if v.f_files else None,
                                "quota": "unknown"}
                labels[label] = name
            finally:
                os.close(fd)
        except OSError:
            pass
    return {"roles": labels, "volumes": fs}


def memavailable():
    match = re.search(r"^MemAvailable:\s+(\d+)\s+kB$", read(PROC / "meminfo"), re.M)
    return int(match[1]) * 1024 if match else None


def ident(pid):
    # stat fields: state=3, ppid=4, starttime=22, rss=24.
    try:
        line = (PROC / str(pid) / "stat").read_text(errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        return None
    left, _, rest = line.rpartition(") ")
    x = rest.split()
    return left.partition("(")[2], x[0], int(x[1]), int(x[19]), int(x[21]) * os.sysconf("SC_PAGE_SIZE")


def membership(pid):
    return read(PROC / str(pid) / "cgroup").strip()


def locate(cg, table):
    # Do not assume /sys/fs/cgroup belongs to the job. Only unambiguous cgroup v2.
    rows = [s[3:] for s in cg.splitlines() if s.startswith("0::/")]
    if len(rows) != 1 or ".." in Path(rows[0]).parts:
        return []
    found = []
    for root, mount, kind in table.values():
        if kind != "cgroup2":
            continue
        try:
            p = mount / Path(rows[0]).relative_to(root)
            levels = []
            while True:
                s = p.stat()
                levels.append((p, s.st_dev, s.st_ino))
                if p == mount:
                    break
                p = p.parent
            found.append(levels)
        except (ValueError, OSError):
            pass
    return found[0] if len(found) == 1 else []


def number(raw):
    raw = raw.strip()
    return int(raw) if raw.isdigit() else None


def counters(text, keys):
    values = {}
    for row in text.splitlines():
        parts = row.replace(":", "").split()
        if len(parts) == 2 and parts[0] in keys and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    return values


def changes(start, now):
    return {k: v - start[k] for k, v in now.items() if k in start and v >= start[k]} or None


def memory(levels):
    # Visible cgroup v2 scopes, leaf first. Never add their counters together.
    result = []
    for path, dev, ino in levels:
        try:
            st = path.stat()
            if (st.st_dev, st.st_ino) != (dev, ino):
                return []
        except OSError:
            return []
        limit = read(path / "memory.max").strip()
        values = counters(read(path / "memory.events"), {"low", "high", "max", "oom", "oom_kill", "oom_group_kill"})
        io = Counter()
        for line in read(path / "io.stat").splitlines():
            for entry in line.split()[1:]:
                k, _, v = entry.partition("=")
                if k in {"rbytes", "wbytes", "rios", "wios"} and v.isdigit():
                    io[k] += int(v)
        result.append(dict(max_bytes="max" if limit == "max" else number(limit),
                           current=number(read(path / "memory.current")),
                           peak=number(read(path / "memory.peak")), events=values, io=dict(io)))
    return result


def memory_report(initial, current):
    if not initial or len(initial) != len(current):
        return None
    for before, row in zip(initial, current):
        row["events_delta"] = changes(before["events"], row["events"])
        row["io_delta"] = changes(before["io"], row.pop("io"))
        a, b = before["peak"], row["peak"]
        row["peak_delta"] = b - a if a is not None and b is not None and b >= a else None
    return current


def outputs(directory):
    # Sample executable-mode ET_EXEC/ET_DYN outputs in this profile's deps directory.
    # No recursive scans, symbol reads or content export. One record per hard-linked inode.
    found, dwo, partial = {}, {}, False
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                try:
                    s = entry.stat(follow_symlinks=False)
                    if not stat.S_ISREG(s.st_mode):
                        continue
                    # Split DWARF sidecars are not executable. Count their allocation
                    # by suffix and inode, without opening a large set of debug files.
                    if entry.name.endswith(".dwo"):
                        dwo[s.st_dev, s.st_ino] = (s.st_size, s.st_blocks * 512)
                        continue
                    if not s.st_mode & 0o111:
                        continue
                    fd = os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    try:
                        h, s = os.read(fd, 18), os.fstat(fd)
                    finally:
                        os.close(fd)
                    if h.startswith(b"\x7fELF\x02\x01") and h[16:18] in (b"\x02\0", b"\x03\0"):
                        found[s.st_dev, s.st_ino] = (s.st_size, s.st_blocks * 512)
                except OSError:
                    partial = True
    except FileNotFoundError:
        return {}, {}, False
    except OSError:
        return {}, {}, True
    return found, dwo, partial


def allocation_report(before, live, partial):
    added = {i: size for i, size in live.items() if i not in before}
    return dict(live=len(live), new_live=len(added), allocated=sum(x[1] for x in live.values()),
                new_bytes=sum(x[0] for x in added.values()), new_allocated=sum(x[1] for x in added.values()),
                partial=partial)


def allocation_peaks(previous, elapsed, elf, dwo):
    # Combined means the same scan, not the sum of two independent maxima.
    peaks = previous.copy()
    for key, size in (("elf", elf), ("dwo", dwo), ("combined", elf + dwo)):
        if key not in peaks or size > peaks[key]["allocated"]:
            peaks[key] = dict(allocated=size, at_ms=elapsed)
    return peaks


def rust_lld():
    # Query only the pinned toolchain, never execute a binary discovered through /proc.
    try:
        root = subprocess.check_output(["rustc", "--print", "sysroot"], stderr=subprocess.DEVNULL,
                                       text=True, timeout=10).strip()
        p = Path(root) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
        s = p.stat()
        info = subprocess.check_output([p, "-flavor", "gnu", "--version"], stderr=subprocess.DEVNULL,
                                       text=True, timeout=10)
        m = re.search(r"\bLLD (\d+(?:\.\d+){1,3})\b", info)
        return (s.st_dev, s.st_ino), m[1] if m else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None, None


def processes(root, scope, pinned, seen_io):
    # Count leaf linker processes, not compiler drivers or nested linker wrappers.
    todo, visited, links, parents = [(root, None)], set(), {}, set()
    executions = {}
    partial, scope_ok, rss, tasks, matched = False, True if scope else None, 0, 0, False
    while todo:
        pid, parent = todo.pop()
        if pid in visited:
            continue
        visited.add(pid)
        try:
            info = ident(pid)
            if not info or (parent is not None and info[2] != parent):
                partial = True
                continue
            if info[1] in ("Z", "X"):
                continue
            rss += info[4]
            base = PROC / str(pid)
            if scope and membership(pid) != scope:
                scope_ok = False
            if info[0] in LINKERS:
                links[pid] = info[0]
                parents.add(info[2])
                values = counters(read(base / "io"), {"read_bytes", "write_bytes", "cancelled_write_bytes"})
                executions[pid] = (info[3], values)
                try:
                    st = (base / "exe").stat()
                    if (st.st_dev, st.st_ino) == pinned:
                        links[pid], matched = "rust-lld", True
                except OSError:
                    pass
            for task in (base / "task").iterdir():
                tasks += 1
                if tasks > 4096:
                    partial = True
                    todo.clear()
                    break
                todo.extend((int(n), pid) for n in (task / "children").read_text().split())
        except (OSError, IndexError, ValueError):
            partial = True
    # A wrapper may subsequently include a waited child's I/O. Do not add both.
    for pid, (start, values) in executions.items():
        key = (pid, start)
        if pid in parents:
            seen_io[key] = {}
        elif values and (key not in seen_io or seen_io[key]):
            seen_io[key] = values
    linkers = Counter(name for pid, name in links.items() if pid not in parents)
    return dict(names=dict(linkers), count=sum(linkers.values()), toolchain_lld=matched, rss=rss,
                same_cgroup=scope_ok, partial=partial)


def crossings(disk, warned):
    first = {}
    for device, values in disk["volumes"].items():
        for limit in THRESHOLDS_MIB:
            if values["avail_bytes"] <= limit * 2**20 and (device, limit) not in warned:
                warned.add((device, limit))
                first.setdefault(device, []).append(limit)
    return first


class Recorder:
    def __init__(self, phase):
        self.phase = phase
        self.pinned, self.version = rust_lld()
        self.scope = membership(os.getpid())
        self.levels = locate(self.scope, mounts())
        self.initial = memory(self.levels)
        self.paths = {"workspace": Path.cwd(), "target": Path("target"), "deps": Path("target/debug/deps"),
                      "tmp": Path(os.environ.get("TMPDIR") or "/tmp"),
                      "cargo": Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")}
        self.base, self.dwo_base, self.uncertain = outputs(self.paths["deps"])
        self.peaks = {}
        split = os.environ.get("CARGO_PROFILE_TEST_SPLIT_DEBUGINFO")
        # Only the outer wrapper's environment is observed. The test-only
        # request follows from the verified launcher, not a read of child environments.
        self.wrapper_split = "unset" if split is None else "unexpected"
        self.aliases, self.low, self.warned = {}, {}, set()
        self.matched, self.names, self.io, self.high = False, set(), {}, None
        self.missing, self.samples = set(), 0
        self.recent = deque(maxlen=8)
        self.start, self.next_at, self.next_elf = time.monotonic(), 0, 0

    def tick(self, pid=None, final=False):
        elapsed = int((time.monotonic() - self.start) * 1000)
        disk = volumes(self.paths, self.aliases)
        for label, fs in disk["volumes"].items():
            low = self.low.setdefault(label, {})
            for k in ("avail_bytes", "avail_inodes"):
                if fs[k] is not None:
                    low[k] = min(low.get(k, fs[k]), fs[k])
        limits = crossings(disk, self.warned)
        group = processes(pid, self.scope, self.pinned, self.io) if pid else None
        if group:
            self.matched |= group["toolchain_lld"]
            self.names.update(group["names"])
            if not group["partial"] or group["count"]:
                self.high = max(self.high or 0, group["count"])
        if limits or final or elapsed >= self.next_elf:
            live, dwo, partial = outputs(self.paths["deps"])
            self.elf = dict(at_ms=elapsed, **allocation_report(self.base, live, self.uncertain or partial))
            self.dwo = dict(at_ms=elapsed, **allocation_report(self.dwo_base, dwo, self.uncertain or partial))
            self.peaks = allocation_peaks(self.peaks, elapsed, self.elf["allocated"], self.dwo["allocated"])
            self.next_elf = elapsed + 5000
        totals = Counter()
        for io in self.io.values():
            totals.update(io)
        self.samples += 1
        levels = memory_report(self.initial, memory(self.levels))
        available = memavailable()
        if available is None:
            self.missing.add("mem_available")
        if not levels or "oom_kill" not in (levels[0]["events_delta"] or {}):
            self.missing.add("cgroup_events")
        if not levels or levels[0]["peak"] is None:
            self.missing.add("cgroup_peak")
        if not levels or not levels[0]["io_delta"]:
            self.missing.add("cgroup_io")
        if group and (group["partial"] or group["same_cgroup"] is not True):
            self.missing.add("process_scope")
        if self.elf["partial"]:
            self.missing.add("elf_dwo_scan")
        if final:
            if self.wrapper_split != "unset":
                self.missing.add("wrapper_split_override")
            if self.phase == "test" and not self.dwo["new_allocated"]:
                self.missing.add("new_dwo")
            if not self.matched or not self.version:
                self.missing.add("linker_version")
            if not totals:
                self.missing.add("linker_io")
            if disk["roles"]["deps"] is None:
                self.missing.add("deps_volume")
        row = dict(ms=elapsed, final=final, linker_sample=group, names_seen=sorted(self.names),
                   wrapper_split=self.wrapper_split, fixture_split="unchanged" if self.phase == "test" else None,
                   test_split_requested="unpacked" if self.phase == "test" else None,
                   request_source="verified_launcher" if self.phase == "test" else None,
                   deps_dwo=self.dwo, deps_sampled_peaks=self.peaks,
                   rust_lld_version=self.version if self.matched else None, peak_linkers=self.high,
                   sampled_linker_io=dict(totals) or None, mem_available_bytes=available,
                   cgroup_v2_leaf_first=levels,
                   low={k: v.copy() for k, v in self.low.items()}, deps_elf=self.elf, **disk)
        self.recent.append(row)
        if limits or elapsed >= self.next_at or final:
            emit(phase=self.phase, first_below_mib=limits, sample=row)
            self.next_at = elapsed + 30000

    def finish(self, status):
        if status:
            for row in self.recent:
                emit(phase=self.phase, tail=row)
        self.tick(final=True)


def evidence_complete(rec):
    # A terminal evidence bit, not a claim of continuous coverage. Intermediate
    # process / file sampling gaps and optional counters stay in GATE_OBSERVE.
    if not rec or rec.samples < 2 or not rec.recent or rec.uncertain:
        return False
    last = rec.recent[-1]
    if not (last["final"] and last["wrapper_split"] == "unset"
            and last["mem_available_bytes"] is not None
            and rec.matched and last["rust_lld_version"] and last["peak_linkers"]
            and not last["deps_elf"]["partial"] and not last["deps_dwo"]["partial"]):
        return False
    for role in ("workspace", "target", "deps", "tmp", "cargo"):
        disk = last["volumes"].get(last["roles"][role])
        if (not disk or disk["type"] == "unknown" or not disk["unit_bytes"]
                or disk["avail_bytes"] is None or disk["avail_inodes"] is None):
            return False
    return rec.phase == "clippy" or (
        rec.phase == "test" and last["deps_dwo"]["new_live"] > 0
        and last["deps_dwo"]["new_allocated"] > 0
    )


# One runner, one cold fixture build, one focused Cargo invocation, then three
# launches of the very same libtest. These are NOT extra workspace pass counts.
FOCUS = {
    "gateway_sdk_transport": (
        "openbot-infra", "test", "tests/gateway_sdk_transport.rs",
        ("account_tests::account_profile_does_not_follow_redirect_and_cancellation_closes_exact_body",)),
    "xtask": ("openbot-testkit", "bin", "src/bin/xtask.rs", ("tests::owners_match_workspace_members",)),
    "openbot_server": (
        "openbot-server", "lib", "src/lib.rs",
        ("config::server::tests::startup_recovery_host_requires_one_owner_file",
         "http::tests::request_span_carries_the_declared_fields",
         "http::tests::request_span_name_matches_the_constant",
         "http::tests::request_span_fields_are_exactly_the_declared_ledger",
         "http::tests::spans_never_carry_the_auth_context_itself",
         "http::tests::list_returns_camel_case_channel_page",
         "http::tests::health_is_public_and_always_ok")),
}
SERVER = "openbot_server"
EXACT = [case for _, _, _, cases in FOCUS.values() for case in cases]
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def volumes_ready(root, phase):
    # Do not interrupt any process or change quotas. Recheck before NEW work.
    paths = [root, Path(os.environ.get("TMPDIR") or "/tmp"), Path(os.environ["RUNNER_TEMP"]),
             Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")]
    for relative in ("target", "target/debug", "target/debug/deps"):
        path = root / relative
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        if path.resolve(strict=True) != path:
            raise ValueError("redirected diagnostic target")
        paths.append(path)
    for path in paths:
        if not path.is_dir():
            raise ValueError("unknown diagnostic volume")
        v = os.statvfs(path)
        if min(v.f_blocks, v.f_files, v.f_bavail, v.f_favail) <= 0:
            raise ValueError("exhausted or unknown capacity before " + phase)


def harness_identity(root, name, obj, runs):
    # No filesystem search, arbitrary path, inferred cargo hash, or absent run.
    import hashlib

    crate, kind, src, _ = FOCUS[name]
    package = root / "crates" / crate
    manifest, source = package / "Cargo.toml", package / src
    target, profile = obj["target"], obj["profile"]
    exe = Path(obj["executable"])
    files = obj.get("filenames")
    if not (obj["reason"] == "compiler-artifact" and profile["test"] is True
            and target["name"] == name and target["kind"] == [kind]
            and obj["package_id"].startswith("path+" + package.as_uri() + "#")
            and obj["manifest_path"] == str(manifest) and target["src_path"] == str(source)
            and all(p.is_file() and p.resolve(strict=True) == p for p in (source, manifest))
            and isinstance(files, list) and all(isinstance(f, str) for f in files)
            and files.count(str(exe)) == 1 and exe.is_absolute()
            and obj["executable"] == str(exe) and exe.resolve(strict=True) == exe
            and exe.parent == root / "target/debug/deps"
            and re.fullmatch(re.escape(name) + r"-[0-9a-f]{16}", exe.name)
            and stat.S_ISREG(exe.lstat().st_mode) and os.access(exe, os.X_OK)
            and runs.count(exe) == 1):
        raise ValueError("missing or ambiguous Cargo harness identity")
    with exe.open("rb") as stream:
        m = os.fstat(stream.fileno())
        if stream.read(4) != b"\x7fELF":
            raise ValueError("expected Linux test artifact")
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return exe, (m.st_dev, m.st_ino, m.st_size, digest)


def outcome(key, code, valid, **details):
    ok = code == 0 and valid
    emit(diagnostic=key, command_exit=code, complete=ok, **details)
    # A result bit belongs to this one test stage. Never interpolate test text.
    try:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            print(key + "=" + ("1" if ok else "0"), file=stream)
    except OSError:
        emit(diagnostic=key, output="unavailable")


def focused(root, env):
    import threading

    command = ["cargo", "test", "--workspace", "--all-features", "--locked", "--lib",
               "--bin", "xtask", "--test", "gateway_sdk_transport", "--no-fail-fast",
               "--message-format=json-render-diagnostics", "--", "--exact", *EXACT]
    artifacts = {name: [] for name in FOCUS}
    finished, runs, groups, pending = [], [], [], []
    invalid = []
    emit(diagnostic="focus", command=command)
    # Cargo emits machine records on stdout, run identities on stderr. Keep
    # streams separate; forward compiler diagnostics and human test results.
    with subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, errors="replace") as job:
        def diagnostics():
            for line in job.stderr:
                sys.stderr.write(line)
                match = re.fullmatch(r"Running .+ \(([^()]+)\)", ANSI.sub("", line).strip())
                if match:
                    runs.append(root / match.group(1))

        reader = threading.Thread(target=diagnostics)
        reader.start()
        for line in job.stdout:
            stripped = ANSI.sub("", line).strip()
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                except ValueError:
                    invalid.append("json")
                    continue
                if not isinstance(obj, dict):
                    invalid.append("message")
                    continue
                if obj.get("reason") == "build-finished":
                    finished.append(obj.get("success") is True)
                if obj.get("reason") == "compiler-artifact" and obj.get("executable"):
                    name = obj["target"]["name"]
                    if name in FOCUS and obj["profile"]["test"] is True:
                        artifacts[name].append(obj)
                continue
            print(line, end="", flush=True)
            match = re.fullmatch(r"test (.+) \.\.\. ok", stripped)
            if match:
                pending.append(match.group(1))
            if stripped.startswith("test result: "):
                groups.append(pending)
                pending = []
        reader.join()
        code = job.wait()

    valid = not invalid and finished == [True] and not pending and len(runs) == len(groups)
    server = None
    for name, (_, _, _, expected) in FOCUS.items():
        try:
            [record] = artifacts[name]
            path, identity = harness_identity(root, name, record, runs)
            covered = Counter(groups[runs.index(path)]) == Counter(expected)
            emit(diagnostic="harness", name=name, tests_exact=covered, sha256=identity[-1])
            valid = valid and covered
            if name == SERVER and finished == [True] and not invalid:
                server = (record, path, identity)
        except (OSError, ValueError, TypeError, IndexError, KeyError):
            emit(diagnostic="harness", name=name, identity="unverified")
            valid = False
    passed = Counter(case for group in groups for case in group)
    valid = valid and passed == Counter(EXACT)
    outcome("focus", code, valid, names={k: passed[k] for k in EXACT})
    return server


def cold_server(root, env, key, server):
    record, path, identity = server
    # A new direct process, not a second Cargo build. Use the package cwd;
    # no flags/filters, thread-count override, installed subscriber or retry.
    if harness_identity(root, SERVER, record, [path]) != (path, identity):
        raise ValueError("server libtest identity changed")
    if "RUST_TEST_THREADS" in env or len(os.sched_getaffinity(0)) < 2:
        raise ValueError("parallel runner not available")
    package = root / "crates" / FOCUS[SERVER][0]
    passed, ignored, counts, totals = [], [], [], []
    with subprocess.Popen([str(path)], cwd=package, env=env, stdout=subprocess.PIPE,
                          text=True, errors="replace") as job:
        emit(diagnostic=key, direct_libtest=True, pid=job.pid, sha256=identity[-1],
             parallelism="default", available_cpus=len(os.sched_getaffinity(0)))
        for line in job.stdout:
            s = ANSI.sub("", line).strip()
            if match := re.fullmatch(r"test (.+) \.\.\. ok", s):
                name = match.group(1)
                passed.append(name)
                if name in FOCUS[SERVER][3]:
                    print(line, end="", flush=True)
            elif match := re.fullmatch(r"test (.+) \.\.\. ignored(?:, .*)?", s):
                ignored.append(match.group(1))
            else:
                if s.startswith("running "):
                    counts.append(s)
                if s.startswith("test result: "):
                    totals.append(s)
                print(line, end="", flush=True)
        code = job.wait()
    summary = "test result: ok. 299 passed; 0 failed; 113 ignored; 0 measured; 0 filtered out;"
    named = {name: passed.count(name) for name in FOCUS[SERVER][3]}
    valid = (counts == ["running 412 tests"] and len(totals) == 1
             and totals[0].startswith(summary) and len(passed) == 299
             and len(ignored) == 113 and len(set(passed + ignored)) == 412
             and all(count == 1 for count in named.values()))
    outcome(key, code, valid, pid=job.pid, passed=len(passed), ignored=len(ignored), names=named)


def before_workspace(env):
    root = Path.cwd()
    server = None
    errors = (ValueError, OSError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError)
    try:
        volumes_ready(root, "focus")
        server = focused(root, env)
    except errors as error:
        outcome("focus", None, False, blocked=type(error).__name__)
    for key in ("server1", "server2", "server3"):
        if server is None:
            outcome(key, None, False, blocked="no_verified_harness")
            continue
        try:
            volumes_ready(root, key)
            cold_server(root, env, key, server)
        except errors as error:
            outcome(key, None, False, blocked=type(error).__name__)
    # The full Cargo run retains its own real status and is NOT skipped for
    # an independent test failure. Missing prerequisite capacity is a block.
    volumes_ready(root, "workspace")


def main(script):
    phase = STEPS.get(Path(script).read_text(encoding="utf-8-sig").strip())
    if not phase:
        return 2
    # Execute the original runner script exactly once with the original shell, cwd,
    # environment and standard streams. Never stop or retry the job for a low reading.
    try:
        rec = Recorder(phase)
        image, version = os.environ.get("ImageOS", ""), os.environ.get("ImageVersion", "")
        emit(phase=phase, image=image if re.fullmatch(r"ubuntu\d{2,4}", image) else None,
             image_version=version if re.fullmatch(r"\d{8}\.\d+\.\d+", version) else None,
             sampler="starting", quota="unknown")
        rec.tick()
    except Exception:
        rec = None
    job = subprocess.Popen(["/usr/bin/bash", "-e", script])
    try:
        if rec:
            while job.poll() is None:
                rec.tick(job.pid)
                try:
                    job.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    pass
    except Exception:
        rec = None
    status = job.wait()
    if rec:
        try:
            rec.finish(status)
        except Exception:
            rec = None
    code = status if status >= 0 else 128 - status
    try:
        emit(phase=phase, gate_exit=code, signal=-status if status < 0 else None,
             sampler="finished" if rec else "incomplete",
             samples=rec.samples if rec else None, gaps=sorted(rec.missing) if rec else None)
        # Only a fixed bit, after a flushed exit record. Missing output blocks
        # the separate verdict, never masks the gate's own return code.
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            print("observed=" + ("1" if evidence_complete(rec) else "0"), file=stream)
    except Exception:
        pass  # The observation channel cannot replace the gate's exit status.
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
