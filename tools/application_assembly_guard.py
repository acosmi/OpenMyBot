#!/usr/bin/env python3
"""Find constructor owners without mistaking cfg(test) modules for production."""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True
from tauri_background_assembly_guard import (
    GuardError, TOKEN, _blank_literals_and_comments, _paired, _split_arguments, _tokens, _unique,
)


MODULE = re.compile(
    r"(?P<attrs>(?:#\s*\[[^\]]*\]\s*)*)"
    r"(?:pub(?:\([^)]*\))?\s+)?mod\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<end>[;{])"
)
CFG = re.compile(r"#\s*\[\s*cfg\s*\((?P<predicate>[^\]]*)\)\s*\]")
ALL = re.compile(r"all\s*\((?P<members>.*)\)", re.DOTALL)
PATH_ATTRIBUTE = re.compile(r'#\s*\[\s*path\s*=\s*"([^"\\]+)"\s*\]')
CONSTRUCTOR = re.compile(r"\bOpenMyBotApplication\s*::\s*new\b")


def _test_only(attrs: str) -> bool:
    """`#[cfg(test)]` or `#[cfg(all(…, test, …))]`; `any(…)` and `not(…)` never qualify."""

    for attribute in CFG.finditer(attrs):
        predicate = attribute.group("predicate").strip()
        if predicate == "test":
            return True
        members = ALL.fullmatch(predicate)
        if not members:
            continue
        depth, start, text = 0, 0, members.group("members") + ","
        for index, char in enumerate(text):
            depth += {"(": 1, ")": -1}.get(char, 0)
            if char == "," and depth == 0:
                if text[start:index].strip() == "test":
                    return True
                start = index + 1
    return False


def _block_end(clean: str, opening: int) -> int:
    depth = 0
    for index in range(opening, len(clean)):
        if clean[index] == "{":
            depth += 1
        elif clean[index] == "}":
            depth -= 1
            if depth == 0:
                return index + 1
    raise GuardError("unclosed Rust module")


def _normal_path(path: PurePosixPath) -> PurePosixPath:
    parts: list[str] = []
    for part in path.parts:
        if part == "..":
            if not parts:
                raise GuardError("module path escapes source root")
            parts.pop()
        elif part != ".":
            parts.append(part)
    return PurePosixPath(*parts)


def _module_facts(path: PurePosixPath, source: str):
    clean = _blank_literals_and_comments(source)
    modules = list(MODULE.finditer(clean))
    inline = [
        (match.start(), _block_end(clean, match.end() - 1), match.group("name"))
        for match in modules if match.group("end") == "{"
    ]
    test_ranges = [
        (match.start(), _block_end(clean, match.end() - 1))
        for match in modules
        if match.group("end") == "{" and _test_only(match.group("attrs"))
    ]
    in_test = lambda offset: any(start <= offset < end for start, end in test_ranges)
    base = path.parent if path.name in {"lib.rs", "main.rs", "mod.rs"} else path.with_suffix("")
    edges = []
    for match in modules:
        if match.group("end") != ";":
            continue
        attrs = source[match.start("attrs"):match.end("attrs")]
        explicit = PATH_ATTRIBUTE.search(attrs)
        if "path" in match.group("attrs") and explicit is None:
            raise GuardError(f"{path}: unsupported module path attribute")
        parents = [name for start, end, name in inline if start < match.start() < end]
        if explicit:
            target = path.parent.joinpath(*parents, explicit.group(1))
            candidates = [_normal_path(target)]
        else:
            directory = base.joinpath(*parents, match.group("name"))
            candidates = [directory.with_suffix(".rs"), directory / "mod.rs"]
        test_only = _test_only(match.group("attrs")) or in_test(match.start())
        edges.extend((target, test_only) for target in candidates)

    # A second include!/#[path] production reference cancels a test-only exclusion.
    # Computed includes are unsupported rather than silently assumed to be test code.
    for match in re.finditer(r"\binclude\s*!\s*\([^)]*\)", clean):
        raw = source[match.start():match.end()]
        literal = re.fullmatch(r'include\s*!\s*\(\s*"([^"\\]+)"\s*\)', raw)
        if not literal:
            raise GuardError(f"{path}: computed include! needs a reviewed source boundary")
        edges.append((_normal_path(path.parent / literal.group(1)), in_test(match.start())))

    chars = list(clean)
    for start, end in test_ranges:
        chars[start:end] = " " * (end - start)
    return "".join(chars), edges


def production_owners(sources: dict[str, str]) -> set[str]:
    """Only exclude a module when every observed code reference is test-only."""
    cleaned: dict[PurePosixPath, str] = {}
    incoming: dict[PurePosixPath, list[tuple[PurePosixPath, bool]]] = defaultdict(list)
    for name, source in sources.items():
        path = PurePosixPath(name)
        cleaned[path], edges = _module_facts(path, source)
        for target, test_only in edges:
            incoming[target].append((path, test_only))
    excluded: set[PurePosixPath] = set()
    while True:
        newly_excluded = {
            target for target, references in incoming.items()
            if target in cleaned and target not in excluded
            and all(test_only or owner in excluded for owner, test_only in references)
        }
        if not newly_excluded:
            break
        excluded.update(newly_excluded)
    return {
        str(path) for path, source in cleaned.items()
        if path not in excluded and CONSTRUCTOR.search(source)
    }


SERVER = "crates/openmybot-server/src/main.rs"
ASSEMBLY = "crates/openmybot-infra/src/application_assembly.rs"


def _direct(tokens: list[str], shape: str) -> int:
    """Return the end of one top-level statement prefix, not a nested example."""
    marker = tuple(_tokens(shape))
    start = _unique(tokens, marker, shape)
    before = tokens[:start]
    if (before and before[-1] not in {";", "}"}) or any(
        before.count(left) != before.count(right) for left, right in ("()", "[]", "{}")
    ):
        raise GuardError(f"expected direct, unconditional {shape}")
    return start + len(marker)


def _body(tokens: list[str], signature: str, *params: str) -> list[str]:
    start = _direct(tokens, signature + "(")
    close = _paired(tokens, start - 1, "(", ")")
    if _split_arguments(tokens[start:close]) != [_tokens(param) for param in params]:
        raise GuardError(f"unexpected parameters: {signature}")
    try:
        opening = tokens.index("{", close + 1)
    except ValueError as error:
        raise GuardError(f"missing body: {signature}") from error
    if ";" in tokens[close + 1:opening]:
        raise GuardError(f"expected a definition: {signature}")
    return tokens[opening + 1:_paired(tokens, opening, "{", "}")]


def _server_input(server: list[str]) -> None:
    entry = "assemble_postgres_server_application"
    if (
        "assemble_postgres_application" in server
        or "assemble_postgres_desktop_application" in server
        or "assemble_with_automation" in server
    ):
        raise GuardError("Server may only consume the scoped assembly entry")
    imports = _direct(server, "use openmybot_infra::application_assembly::{")
    names = _split_arguments(server[imports:_paired(server, imports - 1, "{", "}")])
    if [entry] not in names or server.count(entry) != 2:
        raise GuardError("expected the Infra Server import and one direct use")
    main = _body(server, "#[tokio::main] async fn main")
    start = _direct(main, f"let application_assembly = {entry}(PostgresApplicationAssemblyInput {{")
    end = _paired(main, start - 1, "{", "}")
    if main[end + 1:end + 6] != [")", ".", "await", "?", ";"]:
        raise GuardError("Server must await the scoped assembly result")
    fields = _split_arguments(main[start:end])
    for key, value in (
        ("pool", "pool.clone()"),
        ("deployment", "deployment.clone()"),
        ("tenant", "tenant.clone()"),
        ("delegation_authority", "None"),
    ):
        if [f for f in fields if f[0] == key] != [_tokens(f"{key}: {value}")]:
            raise GuardError(f"Server assembly input drift: {key}")


def check_assembly(server_source: str, assembly_source: str) -> None:
    """Check the two real wrappers and their sole shared construction boundary."""
    server = TOKEN.findall(_module_facts(PurePosixPath(SERVER), server_source)[0])
    infra = TOKEN.findall(_module_facts(PurePosixPath(ASSEMBLY), assembly_source)[0])
    _server_input(server)
    input_param = "input: PostgresApplicationAssemblyInput"
    sdk_param = "sdk_gateway: Option<DesktopSdkGatewayAssemblyInput>"
    generic = _body(infra, "pub async fn assemble_postgres_application", input_param)
    desktop = _body(
        infra,
        "pub async fn assemble_postgres_desktop_application",
        input_param,
        sdk_param,
    )
    scoped = _body(infra, "pub async fn assemble_postgres_server_application", input_param)
    shared = _body(
        infra,
        "async fn assemble_with_automation",
        input_param,
        "automation_authority: Option<crate::automation::PostgresAutomationAuthority>",
        sdk_param,
    )
    if generic != _tokens("assemble_with_automation(input, None, None).await"):
        raise GuardError("generic assembly must delegate without Server automation")
    if desktop != _tokens("assemble_with_automation(input, None, sdk_gateway).await"):
        raise GuardError("Desktop assembly must delegate without Server automation")
    if scoped != _tokens("""
        if input.delegation_authority.is_some() {
            return Err(fail("server_automation_authority"));
        }
        let authority = crate::automation::PostgresAutomationAuthority::new(
            input.pool.clone(), input.deployment.clone(), input.tenant.clone(),
        );
        assemble_with_automation(input, Some(authority), None).await
    """):
        raise GuardError("Server wrapper must reject outside delegation and forward its own authority")
    # One private definition and the three explicit tail calls above; no fourth caller.
    if infra.count("assemble_with_automation") != 4:
        raise GuardError("unexpected shared assembly reference")
    _unique(infra, ("PostgresAutomationAuthority", "::", "new"), "scoped authority constructor")
    _unique(infra, ("OpenMyBotApplication", "::", "new"), "shared application constructor")
    _unique(infra, tuple(_tokens("Arc<dyn ApplicationService> =")), "typed application boundary")
    _unique(infra, tuple(_tokens("Arc::new(application)")), "application erasure")
    scoped_authority = _direct(shared, """
        let automation_enabled = automation_authority.is_some();
        let delegation_authority = automation_authority
            .map(|authority| Arc::new(authority) as Arc<dyn openmybot_application::DelegationAuthority>)
            .or(delegation_authority);
    """)
    created = _direct(shared, "let application = OpenMyBotApplication::new(")
    erased = _direct(shared, "let application: Arc<dyn ApplicationService> = Arc::new(application);")
    if not scoped_authority < created < erased:
        raise GuardError("expected shared authority, constructor, then typed erasure")



def repository_sources(root: Path) -> dict[str, str]:
    paths = [
        root / ASSEMBLY,
        root / SERVER,
        *sorted((root / "crates/openmybot-desktop/src").rglob("*.rs")),
    ]
    return {path.relative_to(root).as_posix(): path.read_text(encoding="utf-8") for path in paths}


def main() -> int:
    try:
        root = Path(__file__).resolve().parent.parent
        sources = repository_sources(root)
        check_assembly(sources[SERVER], sources[ASSEMBLY])
        for owner in sorted(production_owners(sources)):
            print(owner)
        return 0
    except (GuardError, OSError) as error:
        print(f"Application assembly source guard: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
