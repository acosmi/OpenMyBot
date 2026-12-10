#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    printf 'Usage: %s <read-only path to Wrok Bot checkout>\n' "$0" >&2
    exit 2
fi

source_tree=$1
project=$(cd "$(dirname "$0")/.." && pwd)
pin=c1cee1f028c10b963e54a3c118db9b4d45941884
snapshot=$(mktemp -d /tmp/connectors-wrokbot.XXXXXX)
trap 'rm -rf -- "$snapshot"' EXIT

git --no-optional-locks -C "$source_tree" archive --format=tar "$pin" \
    .cargo Cargo.lock Cargo.toml LICENSE NOTICE apps crates fixtures openmybot \
    rust-toolchain.toml rustfmt.toml test-support | tar -xf - -C "$snapshot"
cmp \
    <(git --no-optional-locks -C "$source_tree" show "$pin:crates/openbot-infra/src/mcp.rs") \
    "$snapshot/crates/openbot-infra/src/mcp.rs"
cp "$project/verification/wrokbot_mcp.rs" "$snapshot/crates/openbot-infra/tests/connectors_m0.rs"

binary=$(
    cd "$snapshot"
    CARGO_TARGET_DIR="$snapshot/target" \
    CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_TEST_INCREMENTAL=false CARGO_PROFILE_TEST_STRIP=none \
        cargo test --locked -p openbot-infra --no-default-features \
        --features server-runtime --test connectors_m0 --no-run --message-format=json |
        python3 -c '
import json, sys
binaries = []
for line in sys.stdin:
    message = json.loads(line)
    if message.get("target", {}).get("name") == "connectors_m0" and message.get("executable"):
        binaries.append(message["executable"])
if len(binaries) != 1:
    raise SystemExit("pinned test executable not found")
print(binaries[0])
'
)

cd "$project"
CONNECTORS_M0_HOST_TEST_BINARY="$binary" \
    cargo test --locked --bin connectors tests::wrokbot_pinned_https -- --exact --ignored --nocapture
