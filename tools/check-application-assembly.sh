#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

fail() {
  echo "Application assembly guard: $*" >&2
  exit 1
}

# The source guard checks the scoped Server call, both wrappers and the single
# shared typed boundary before printing the production constructor owners.
owners=$(python3 -B tools/application_assembly_guard.py)
[[ "$owners" == "crates/openmybot-infra/src/application_assembly.rs" ]] || \
  fail "production OpenMyBotApplication constructor owners drift: ${owners:-none}"

source=$(awk '/^#\[cfg\(test\)\]/{exit} {print}' crates/openmybot-infra/src/application_assembly.rs)
if rg -n 'std::env|axum::|tauri::|Webview|TcpListener|ServerBuilder' <<<"$source" >/dev/null; then
  fail "shared assembly gained environment or transport/window ownership"
fi
if rg -n 'KEY_ENCRYPTION_KEY|DATABASE_URL|OPEN(MY)?BOT_' <<<"$source" >/dev/null; then
  fail "shared assembly gained process configuration fallback"
fi

listener_source=$(awk '/^#\[cfg\(test\)\]/{exit} {print}' crates/openmybot-infra/src/thread_listener.rs)
if rg -n 'std::env|axum::|tauri::|Webview|TcpListener|ServerBuilder|String::|: *String|Vec<String>|Option<String>' \
  <<<"$listener_source" >/dev/null; then
  fail "shared listener config gained transport/window ownership or String secret storage"
fi
[[ $(rg -c 'ThreadListenerDatabase::desktop_local\(' \
  crates/openmybot-desktop/src/desktop_local_bootstrap.rs) == 1 ]] || \
  fail "Desktop data plane must mint one listener config from the owned sidecar"
if rg -n 'DatabaseConfig|to_pg_config' \
  crates/openmybot-desktop/src/desktop_local_bootstrap.rs >/dev/null; then
  fail "Desktop must not reconstruct the Server database config"
fi

echo "Application assembly guard: ok (one OpenMyBotApplication owner; scoped Server consumer=1; generic Server consumer=0; shared typed boundary=1; Desktop listener=1; env/Axum/Tauri/String-secret=0)"
