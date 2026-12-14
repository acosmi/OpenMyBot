"""Read a Cargo PID and its JSON stream. Emit only bounded, path-free observations."""
from collections import deque
import json
import os
from pathlib import Path
import re
import resource
import sys
from threading import Event, Thread
import time

EXPECTED = {"transport_memory_parity": "openbot-testkit", "read_checksum": "openbot-infra",
            "run_terminal_subscriber": "openbot-infra"}
SIGNS = {b"bus error": "bus-error", b"sigbus": "sigbus", b"no space left on device": "enospc",
         b"disk quota exceeded": "edquot", b"input/output error": "io-error",
         b"ld terminated": "linker-terminated", b"out of memory": "out-of-memory",
         b"could not compile": "compile-failure", b"failed to download": "download-failure"}
PROC = Path("/proc")
LINKERS = {"rust-lld", "ld.lld", "lld", "ld", "ld.bfd", "ld.gold", "gold", "mold"}
KNOWN_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "overlay", "tmpfs", "ramfs", "zfs",
            "fuse", "fuseblk", "nfs", "nfs4", "cifs", "virtiofs", "9p"}


def emit(**fields):
    print(json.dumps(fields, separators=(",", ":")), flush=True)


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


def same_namespace(pid):
    try:
        process = PROC / str(pid)
        return process.stat().st_uid == os.geteuid() and all(
            (process / "ns" / n).samefile(PROC / "self/ns" / n) for n in ("mnt", "cgroup", "user"))
    except OSError:
        return False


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


def cg_snapshot(levels):
    result = []
    for path, dev, ino in levels:
        try:
            s = path.stat()
            if (s.st_dev, s.st_ino) != (dev, ino):
                return []
        except OSError:
            return []
        limit = read(path / "memory.max").strip()
        ev = {}
        for line in read(path / "memory.events").splitlines():
            pair = line.split()
            if len(pair) == 2 and pair[0] in ("max", "oom", "oom_kill", "oom_group_kill"):
                ev[pair[0]] = number(pair[1])
        result.append({"max_bytes": "max" if limit == "max" else number(limit),
                       "current_bytes": number(read(path / "memory.current")),
                       "events": ev or None})
    return result


def delta(before, after):
    if not before or len(before) != len(after):
        return None
    def kills(v):
        return (v["events"] or {}).get("oom_kill")
    return [b - a if a is not None and b is not None and b >= a else None
            for a, b in zip(map(kills, before), map(kills, after))]


def descendants(root, start, cg):
    # Restrict inspection to this job. Include every thread's children.
    todo, visited, linkers = [(root, None)], set(), set()
    total = rustc = collect2 = tasks = linker_threads = 0
    partial, scope = False, True if cg else None
    while todo:
        p, parent = todo.pop()
        if p in visited:
            continue
        try:
            info = ident(p)
            if not info or (parent is not None and info[2] != parent) or (p == root and info[3] != start):
                partial = True
                continue
            visited.add(p)
            if info[1] in ("Z", "X"):
                continue
            total += info[4]
            rustc += int(info[0] == "rustc")
            collect2 += int(info[0] == "collect2")
            if info[0] in LINKERS:
                linkers.add(p)
            if cg and membership(p) != cg:
                scope = False
            for task in (PROC / str(p) / "task").iterdir():
                tasks += 1
                linker_threads += int(p in linkers)
                if tasks > 4096:
                    partial = True
                    todo.clear()
                    break
                children = (task / "children").read_text().split()
                todo.extend((int(child), p) for child in children)
        except (OSError, IndexError, ValueError):
            partial = True
    return {"seen": len(visited), "sampled_rss_bytes": total, "linkers_seen": len(linkers),
            "rustc_seen": rustc, "collect2_seen": collect2, "linker_threads_seen": linker_threads,
            "partial": partial, "same_cgroup": scope}


def limits(pid):
    try:
        return ["unlimited" if x == resource.RLIM_INFINITY else x
                for x in resource.prlimit(pid, resource.RLIMIT_FSIZE)]
    except (OSError, AttributeError):
        return None


def sample(pid, stop, ready, completed):
    """Sample in memory every 0.5 s. Keep heartbeats, low-water marks and the final window."""
    try:
        start = time.monotonic()
        first = ident(pid)
        if not first or not same_namespace(pid):
            return
        cg = membership(pid)
        levels = locate(cg, mounts())
        initial = cg_snapshot(levels)
        target = Path(os.environ["CARGO_TARGET_DIR"])
        paths = {"workspace": Path.cwd(), "target": target, "deps": target / "debug/deps",
                 "tmp": Path(os.environ.get("TMPDIR") or "/tmp"),
                 "cargo": Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")}
        aliases, lowest, recent = {}, {}, deque(maxlen=8)
        high, next_at, moved = None, 0, False
        while True:
            elapsed = int((time.monotonic() - start) * 1000)
            info = ident(pid)
            alive = info and info[1] not in ("Z", "X")
            if alive and (info[3] != first[3] or not same_namespace(pid) or membership(pid) != cg):
                moved = True
            group = descendants(pid, first[3], cg) if alive and not moved else None
            if group and (not group["partial"] or group["linkers_seen"]):
                high = max(high or 0, group["linkers_seen"])
            snaps = cg_snapshot(levels) if not moved else []
            disk = volumes(paths, aliases)
            for device, values in disk["volumes"].items():
                low = lowest.setdefault(device, {})
                for key in ("avail_bytes", "avail_inodes"):
                    n = values[key]
                    if n is not None:
                        low[key] = min(low.get(key, n), n)
            row = dict(ms=elapsed, processes=group, mem_available_bytes=memavailable(),
                       cgroup_v2_leaf_first=snaps or None, oom_kill_delta=delta(initial, snaps),
                       fsize_limits=limits(pid) if alive and not moved else None, **disk)
            recent.append(row)
            if elapsed >= next_at:
                emit(sample=row, low=lowest, observed_linker_peak=high)
                next_at = elapsed + 30000
            ready.set()
            if stop.is_set():
                for row in recent:
                    emit(tail=row)
                emit(low=lowest, observed_linker_peak=high, scope_changed=moved)
                if not moved:
                    completed.set()
                break
            stop.wait(0.5)
    except Exception:
        emit(sample_incomplete=True)
    finally:
        ready.set()


def new_elf(message, name):
    meta = message["target"]
    src = Path("crates") / EXPECTED[name] / "tests" / (name + ".rs")
    exe = Path(message["executable"])
    deps = Path(os.environ["CARGO_TARGET_DIR"]) / "debug/deps"
    if (message.get("fresh") is not False or message["profile"].get("test") is not True
            or Path(meta["src_path"]) != src.absolute() or exe.parent != deps
            or not re.fullmatch(name + r"-[0-9a-f]+", exe.name)
            or (name == "run_terminal_subscriber" and "server-runtime" not in message["features"])
            or exe.is_symlink() or not exe.is_file() or not os.access(exe, os.X_OK)):
        return None
    with exe.open("rb") as f:
        return os.fstat(f.fileno()).st_size if f.read(4) == b"\x7fELF" else None


def observe(stream):
    # Only the first line is the shell's PID. Never forward raw diagnostic or command strings.
    pid = int(stream.readline())
    stop, ready, completed = Event(), Event(), Event()
    thread = Thread(target=sample, args=(pid, stop, ready, completed), daemon=True)
    thread.start()
    ready.wait(5)
    artifacts, signs, failed, finished, invalid = {}, set(), set(), [], False
    try:
        for raw in stream:
            lower = raw.lower()
            signs.update(label for token, label in SIGNS.items() if token in lower)
            if not raw.startswith(b"{"):
                continue
            try:
                msg = json.loads(raw)
                reason = msg.get("reason")
                if reason == "build-finished":
                    finished.append(msg.get("success") is True)
                    continue
                target = msg.get("target", {})
                if target.get("kind") != ["test"]:
                    continue
                name = target.get("name")
                if reason == "compiler-message" and name in EXPECTED and msg["message"]["level"] == "error":
                    failed.add(name)
                if reason == "compiler-artifact":
                    if name not in EXPECTED or name in artifacts:
                        invalid = True
                    else:
                        artifacts[name] = new_elf(msg, name)
            except (ValueError, TypeError, KeyError, OSError, AttributeError):
                invalid = True
    finally:
        stop.set()
        thread.join(5)
    emit(fresh_elf_bytes=artifacts, errors=sorted(failed), indicators=sorted(signs),
         build_finished=finished == [True], invalid=invalid, observed=completed.is_set())
    ok = (completed.is_set() and not invalid and not failed and finished == [True]
          and artifacts.keys() == EXPECTED.keys() and all(artifacts.values()))
    return 0 if ok else 2


if __name__ == "__main__":
    try:
        sys.exit(observe(sys.stdin.buffer))
    except Exception:
        # Keep draining rather than replacing a real Cargo failure with a broken pipe.
        for _ in sys.stdin.buffer:
            pass
        emit(observer_incomplete=True)
        sys.exit(2)
