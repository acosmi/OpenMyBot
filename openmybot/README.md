# OpenMyBot

OpenMyBot is the local foreground product assembled from the shared wrokBot engine. Wrok Bot and OpenMyBot are maintained in the same workspace with separate product entry points.

The current command surface is `openmybot init --pg-bin-dir <absolute-directory>`, `openmybot daemon`, `openmybot status [--run <run-id>]`, `openmybot pair <channel> --workspace <absolute-directory> [--run-deadline <seconds>] [--host <host>]`, `openmybot bindings list`, `openmybot bindings revoke <binding-id>`, `openmybot bindings reconfirm <binding-id>`, `openmybot bindings reset-thread <binding-id> --ack-unknown <run-id>`, `openmybot bindings receiver <channel>` (reads one line of standard input per credential field the channel's plugin declares), `openmybot bindings host <host> --workspace <absolute-directory> [--run-deadline <seconds>]`, `openmybot approve <permission-id> [--expect-sha256 <hex-prefix>]`, `openmybot deny <permission-id>`, `openmybot cancel <run-id>`, `openmybot plugins list`, `openmybot plugins add <absolute-directory>`, `openmybot plugins add --built-in <telegram|feishu>` (installs a first-party channel plugin from the binaries shipped beside `openmybot`), `openmybot plugins remove <name>` and `openmybot mcp [--host <host>]`. `<host>` is `crabcode`, `dsh` (DeepSeek Harness) or `agy` (Google Antigravity); `wrok` and `wrokcode` are accepted as `crabcode`, `antigravity` is accepted as `agy`, and `--host` defaults to `crabcode`. Every command except `openmybot mcp` accepts `--data-dir <absolute-directory>` and `--json`; `openmybot mcp` is started by a host, serves five MCP tools on standard input and output, and accepts `--data-dir <absolute-directory>` and `--host <host>` but not `--json`. Data directory selection uses that argument, then `OPENMYBOT_DATA_DIR`, then `$HOME/Library/Application Support/OpenMyBot`.

Before approving, use `openmybot --json status --run <run-id>` to review a permission's tool, input summary and full `input_sha256`. To confirm that request, pass 4 to 64 lowercase hexadecimal digits from the start of the fingerprint to `openmybot approve <permission-id> --expect-sha256 <hex-prefix>`. A mismatch returns `permission_hash_mismatch` (exit 4) and leaves the request pending. An invalid prefix exits 2. On success, `approve` and `deny` display the tool, input summary and first 12 digits of the fingerprint. With `--json`, both commands return `permission_id`, `decision`, `tool_name`, `input_summary`, `input_sha256` and `expires_at`.

Provide PostgreSQL 17 binaries, including `postgres` and `initdb`, in the explicit binary directory. Building the shared server dependencies also requires xmlsec1, libxml2 and OpenSSL. Build a release with `cargo build --release -p omb-cli -p omb-channels` and without `--all-features`, which would add test-only options to the channel plugin binaries. Initialization creates an independent private PostgreSQL cluster and random local keys. The daemon runs in the foreground, supervises that cluster, and exposes a Unix socket protected by the current user's identity and a token rotated at every start. Stop it with SIGINT or SIGTERM.

The data directory's `config.toml` lists the allowed workspace directories in a top-level `workspace_roots` array and configures each host in its own `[hosts.<host>]` section, whose `binary` is the absolute path of that host's executable. A host without a `binary` refuses every start of its runs with `spawn_failed`, and `pair --host` and `bindings host` for it answer `host_not_configured`. The earlier layout with `workspace_roots` inside `[hosts.crabcode]` is refused with `config_invalid`.

Status reports process, PostgreSQL, version, deployment and authentication-failure facts, a channel segment and the installed channel plugins. Channels run as out-of-process channel plugins that `openmybot plugins add` installs into the data directory; the daemon supervises their processes. The dispatcher, outcome delivery through the channel plugins, the host driver for CrabCode, DeepSeek Harness (`dsh`, over ACP stdio with a compiled-in gate) and Google Antigravity (`agy`, over ACP stdio with isolated `HOME` and pre-spawn settings/hooks enforcement), `openmybot mcp` and the host projection for CrabCode are delivered. Each host runs only the versions its compatibility window accepts; the DeepSeek Harness and Google Antigravity windows are empty until a real-machine recheck is recorded. The embedded composition package does not establish model availability.

## Timers

Timers send a prompt through an active sender binding. Get the binding ID from `openmybot bindings list` and create a timer while the daemon is running.

```sh
openmybot timers add --binding <uuid> --name <name> (--cron <expr> | --at <rfc3339>) \
  [--tz <iana>] [--notify <always|on_signal|silent>] [--misfire <coalesce_latest|skip>] \
  [--max-runs <n>] --prompt <text>
openmybot timers list
openmybot timers pause <timer-id>
openmybot timers resume <timer-id>
openmybot timers remove <timer-id>
```

Use `--at` for a one-time RFC 3339 timestamp with an offset, or quote a five-field numeric Cron expression of up to 4,096 UTF-8 bytes for `--cron`. For example, `'0 9 * * 1-5'` runs at 09:00 on weekdays in the chosen IANA zone. The defaults are `--tz UTC`, `--notify on_signal` and `--misfire coalesce_latest`. Cron skips missing local times during a forward clock change and uses the first occurrence of a repeated local time.

`openmybot timers list` automatically reads all pages and returns one list.

After downtime or a pause, `coalesce_latest` runs at most the most recent due slot. If the stored due time is more than 60 seconds late, `skip` advances past the missed slots. Use `--max-runs` to cap a recurring timer's total executions.

## macOS LaunchAgent

After initializing the data directory, run `openmybot service install` to configure automatic startup at sign-in. `openmybot service status` reports whether the file is installed, and `openmybot service uninstall` removes it. All three commands accept `--launch-agents-dir <dir>`. The default file is `$HOME/Library/LaunchAgents/com.acosmi.openmybot.plist`. Run `openmybot status` for daemon health. The service logs go to `logs/launchd.out.log` and `logs/launchd.err.log` under the data directory.

See [中文说明](README.zh-CN.md), [compatibility evidence](compat/README.md), and [host package](plugin/README.md). This development surface has not completed product release validation.
