#!/usr/bin/env bash
set -euo pipefail

# Closed-symbol and forbidden-call-site guard for `wrok-bot-macos-accessibility` (`spec revision R491`).
# Uses POSIX `/usr/bin/nm`, `grep`, `awk`, and `find` (no optional `rg` dependency).

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

fail() {
  echo "macOS native symbol guard: $*" >&2
  exit 1
}

# 1. Verify no first-party workspace Rust source calls event-posting or screen-capture C APIs.
forbidden_call_pattern='\b(CGEventPost|CGEventPostToPid|CGEventCreate[A-Za-z0-9_]*|CGEventTapCreate|CGWindowListCreateImage)\s*\('
while IFS= read -r rs_file; do
  if grep -En "$forbidden_call_pattern" "$rs_file" >/dev/null 2>&1; then
    fail "forbidden event-posting or screen-capture call site in $rs_file"
  fi
done < <(find crates -type f -name '*.rs' | sort)

# 2. On macOS (or when an rlib path is supplied via $1), verify Mach-O undefined symbols in
#    `wrok-bot-macos-accessibility`'s rlib against the exact closed allowlist across the 9
#    checked prefixes: _AX, _kAX, _CG, _kCG, _Sec, _kSec, _CF, _kCF, _proc_.
#    Fail closed on Darwin or when an explicit path is passed: never silently skip.
rlib_path="${1:-}"
if [[ -z "$rlib_path" && "$(uname -s)" == "Darwin" ]]; then
  rlib_path=$(
    cargo build --lib -p wrok-bot-macos-accessibility --locked --message-format=json \
      | jq -r 'select(.reason == "compiler-artifact" and .package_id != null and (.target.name == "wrok_bot_macos_accessibility" or .target.name == "wrok-bot-macos-accessibility") and (.target.kind | index("lib"))) | .filenames[] | select(endswith(".rlib"))' \
      | tail -n 1
  )
  [[ -n "$rlib_path" ]] || fail "cargo build produced no rlib for wrok-bot-macos-accessibility"
fi

if [[ -n "$rlib_path" || "$(uname -s)" == "Darwin" ]]; then
  [[ -n "$rlib_path" && -f "$rlib_path" ]] || fail "rlib not found: ${rlib_path:-<empty>}"

  allowed_symbols=$(cat <<'EOF'
_AXIsProcessTrusted
_AXIsProcessTrustedWithOptions
_AXUIElementCreateSystemWide
_AXUIElementCreateApplication
_AXUIElementSetMessagingTimeout
_AXUIElementGetTypeID
_AXUIElementCopyAttributeValue
_AXUIElementCopyMultipleAttributeValues
_AXUIElementCopyActionNames
_AXUIElementIsAttributeSettable
_AXUIElementGetPid
_AXUIElementPerformAction
_AXUIElementSetAttributeValue
_AXValueGetTypeID
_AXValueGetType
_AXValueGetValue
_CGWindowListCopyWindowInfo
_CGGetDisplaysWithPoint
_CGSessionCopyCurrentDictionary
_CGEventSourceSecondsSinceLastEventType
_SecCodeCopySelf
_SecCodeCopyGuestWithAttributes
_SecCodeCopySigningInformation
_proc_pidpath
_kAXTrustedCheckOptionPrompt
_kCGWindowOwnerPID
_kCGWindowLayer
_kCGWindowOwnerName
_kSecGuestAttributePid
_kSecCodeInfoIdentifier
_kSecCodeInfoTeamIdentifier
_kCFBooleanTrue
_kCFTypeArrayCallBacks
_kCFTypeDictionaryKeyCallBacks
_kCFTypeDictionaryValueCallBacks
_CFRetain
_CFRelease
_CFEqual
_CFGetTypeID
_CFArrayCreate
_CFArrayGetCount
_CFArrayGetValueAtIndex
_CFArrayGetTypeID
_CFDictionaryGetValue
_CFDictionaryGetTypeID
_CFDictionaryCreate
_CFStringGetTypeID
_CFStringGetLength
_CFStringGetBytes
_CFStringCreateWithBytes
_CFNumberGetTypeID
_CFNumberGetValue
_CFNumberCreate
_CFBooleanGetTypeID
_CFBooleanGetValue
EOF
)

  checked_prefix_re='^_(AX|kAX|CG|kCG|Sec|kSec|CF|kCF|proc_)'
  observed=$(/usr/bin/nm -u "$rlib_path" 2>/dev/null \
    | awk '!/[[:space:]]*:$/ && !/:[[:space:]]*$/ && NF > 0 {print $NF}' \
    | grep -E "$checked_prefix_re" \
    | sort -u || true)

  [[ -n "$observed" ]] || fail "no checked framework symbols found in $rlib_path"

  unexpected=""
  while IFS= read -r sym; do
    [[ -z "$sym" ]] && continue
    if ! printf '%s\n' "$allowed_symbols" | grep -qxF "$sym"; then
      unexpected="${unexpected}${sym}"$'\n'
    fi
  done <<< "$observed"

  if [[ -n "$unexpected" ]]; then
    fail "disallowed undefined symbols in $rlib_path:"$'\n'"$unexpected"
  fi
fi

# 3. Verify production dependency-tree isolation: Server (all targets) and Windows/Linux Desktop
#    (--all-features) must never pull in `wrok-bot-macos-accessibility`, while macOS Desktop with
#    `desktop-local-runtime` must include it.
if [[ -z "${1:-}" ]]; then
  server_tree=$(cargo tree -p openmybot-server --all-features --target all -e no-dev --locked)
  if grep -Fq 'wrok-bot-macos-accessibility v' <<<"$server_tree"; then
    fail "wrok-bot-macos-accessibility leaked into openmybot-server production dependency tree"
  fi

  for target in x86_64-pc-windows-msvc aarch64-pc-windows-msvc x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
    non_mac_tree=$(cargo tree -p openmybot-desktop --all-features --target "$target" -e no-dev --locked)
    if grep -Fq 'wrok-bot-macos-accessibility v' <<<"$non_mac_tree"; then
      fail "wrok-bot-macos-accessibility leaked into openmybot-desktop ($target) production dependency tree"
    fi
  done

  for mac_target in aarch64-apple-darwin x86_64-apple-darwin; do
    mac_tree=$(cargo tree -p openmybot-desktop --features desktop-local-runtime --target "$mac_target" -e no-dev --locked)
    if ! grep -Fq 'wrok-bot-macos-accessibility v' <<<"$mac_tree"; then
      fail "openmybot-desktop ($mac_target, desktop-local-runtime) production dependency tree missing wrok-bot-macos-accessibility"
    fi
  done
fi

echo "macOS native symbol guard: ok (closed AX/CG/Sec/CF/proc symbol allowlist, macOS desktop-local-runtime positive + Server/Windows/Linux negative dep-tree isolation, forbidden CGEvent/CGWindowListCreateImage call sites = 0)"
