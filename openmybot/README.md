# OpenMyBot

Quick start: [日本語](QUICKSTART.ja.md) · [한국어](QUICKSTART.ko.md) · [Español (Latinoamérica)](QUICKSTART.es-419.md) · [Português (Brasil)](QUICKSTART.pt-BR.md)

OpenMyBot manages agent tasks through a local daemon, CLI and MCP interface. It shares a Rust engine with Wrok Bot.

**wrok Code (formerly CrabCode)** is the supported host. The [official release repository](https://github.com/acosmi/wrokcode) lists [all releases](https://github.com/acosmi/wrokcode/releases). For a new OpenMyBot installation, download the [v1.1.32 terminal build](https://github.com/acosmi/wrokcode/releases/tag/v1.1.32).

**Host compatibility** is tracked in the [verification records](compat/README.md). OpenMyBot currently accepts only 1.1.27 and 1.1.32. Both passed real-machine checks. The DeepSeek Harness and Google Antigravity drivers have no accepted versions. References to third parties imply no affiliation, certification or endorsement.

The basic commands are `openmybot init --pg-bin-dir <absolute-directory>`, `openmybot daemon`, `openmybot status [--run <run-id>]`, `openmybot pair <channel> --workspace <absolute-directory> [--run-deadline <seconds>] [--host <host>]`, `openmybot bindings list`, `openmybot bindings revoke <binding-id>`, `openmybot bindings reconfirm <binding-id>`, `openmybot bindings reset-thread <binding-id> --ack-unknown <run-id>`, `openmybot bindings receiver <channel>` (reads one line of standard input per credential field the channel's plugin declares), `openmybot bindings host <host> --workspace <absolute-directory> [--run-deadline <seconds>]`, `openmybot approve <permission-id> [--expect-sha256 <hex-prefix>]`, `openmybot deny <permission-id>`, `openmybot cancel <run-id>`, `openmybot plugins list`, `openmybot plugins add <absolute-directory>`, `openmybot plugins add --built-in <telegram|feishu>` (installs a first-party channel plugin from the binaries shipped beside `openmybot`), `openmybot plugins remove <name>` and `openmybot mcp [--host <host>]`.

The default host is wrok Code. Use `--host wrokcode` to select it explicitly. The CLI also accepts `wrok` and `crabcode`. In the configuration file, keep `[hosts.crabcode]` and set `binary` to the absolute path of the installed executable. Other host identifiers are `dsh` (DeepSeek Harness) and `agy` (Google Antigravity, also accepted as `antigravity`).

Every command except `openmybot mcp` accepts `--data-dir <absolute-directory>` and `--json`; `openmybot mcp` is started by a host, serves five MCP tools on standard input and output, and accepts `--data-dir <absolute-directory>` and `--host <host>` but not `--json`. Data directory selection uses that argument, then `OPENMYBOT_DATA_DIR`, then `$HOME/Library/Application Support/OpenMyBot`.

Before approving, use `openmybot --json status --run <run-id>` to review a permission's tool, input summary and full `input_sha256`. To confirm that request, pass 4 to 64 lowercase hexadecimal digits from the start of the fingerprint to `openmybot approve <permission-id> --expect-sha256 <hex-prefix>`. A mismatch returns `permission_hash_mismatch` (exit 4) and leaves the request pending. An invalid prefix exits 2. On success, `approve` and `deny` display the tool, input summary and first 12 digits of the fingerprint. With `--json`, both commands return `permission_id`, `decision`, `tool_name`, `input_summary`, `input_sha256` and `expires_at`.

Provide PostgreSQL 17 binaries, including `postgres` and `initdb`, in the explicit binary directory. Building the shared server dependencies also requires xmlsec1, libxml2 and OpenSSL. Build a release with `cargo build --release -p omb-cli -p omb-channels` and without `--all-features`, which would add test-only options to the channel plugin binaries. Initialization creates an independent private PostgreSQL cluster and random local keys. The daemon runs in the foreground, supervises that cluster, and exposes a Unix socket protected by the current user's identity and a token rotated at every start. Stop it with SIGINT or SIGTERM.

The data directory's `config.toml` lists the allowed workspace directories in a top-level `workspace_roots` array and configures each host in its own `[hosts.<host>]` section, whose `binary` is the absolute path of that host's executable. A host without a `binary` refuses every start of its runs with `spawn_failed`, and `pair --host` and `bindings host` for it answer `host_not_configured`. The earlier layout with `workspace_roots` inside `[hosts.crabcode]` is refused with `config_invalid`.

Status reports process, PostgreSQL, version, deployment and authentication-failure facts, a channel segment and the installed channel plugins. Channels run as out-of-process channel plugins that `openmybot plugins add` installs into the data directory; the daemon supervises their processes. The dispatcher, outcome delivery through the channel plugins, the host driver for wrok Code, DeepSeek Harness (`dsh`, over ACP stdio with a compiled-in gate) and Google Antigravity (`agy`, over ACP stdio with isolated `HOME` and pre-spawn settings/hooks enforcement), `openmybot mcp` and the plugin configuration for wrok Code are delivered. Each host runs only the versions its compatibility window accepts; the DeepSeek Harness and Google Antigravity windows are empty until a real-machine recheck is recorded. The embedded composition package does not establish model availability.

## Channel reply language

With the daemon stopped, add a `[binding_locales]` table to the data directory's `config.toml`. Replace the example UUID with a lowercase, hyphenated `binding_id` from `openmybot bindings list`, then restart the daemon.

```toml
[binding_locales]
"00000000-0000-4000-8000-000000000001" = "ja"
```

An explicit `sender` language wins over its `receiver` language. For the pairing confirmation, set the receiver preference before pairing. Supported tags: `zh-CN`, `en`, `ja`, `ko`, `es-419` and `pt-BR`. Unset bindings keep Simplified Chinese. An invalid key or tag prevents startup. For the labels on human-readable `approve` and `deny` receipts, use `export OPENMYBOT_LOCALE=ja` in your shell. The default CLI receipt is English. Permission notices remain in Chinese. This setting does not translate model output, command names, JSON or error codes.

Queued results retain their language across restarts and retries. To downgrade, drain the queue first and remove the optional table before starting the old binary. An older binary treats pending run results as Chinese. Already rendered message bodies are unchanged.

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

Choose `--notify always` to receive every successful timer result, or `--notify silent` to suppress successful results. The default, `--notify on_signal`, sends actionable results and suppresses a blank summary, the exact summary `NO_SIGNAL`, or a summary containing `[OMB_NO_SIGNAL]`. For a periodic check, tell the host to return `[OMB_NO_SIGNAL]` when it finds nothing actionable.

## Quiet hours and notification spacing

Get the ID of an active sender binding with `openmybot bindings list` and use it as `binding_id` below. Set a quiet window in 24-hour local time with an IANA time zone. This example spans midnight and spaces successful results at least 900 seconds after the most recent run result sent to that binding.

```sh
openmybot bindings notify-policy "$binding_id" --quiet-hours 22:00-07:00 \
  --tz America/Los_Angeles --min-interval 900
openmybot bindings notify-policy "$binding_id" --clear-quiet-hours --clear-min-interval
```

You can set or clear either setting independently. The minimum interval accepts 1 to 86,400 seconds. A successful result due during quiet hours or the minimum interval waits until both allow delivery. Failures, results that require reconciliation, and approval requests remain eligible for immediate delivery.

## Connectors

To make an existing connectors account available to a supported host, add a top-level section to the OpenMyBot data directory's `config.toml` and restart the daemon. Use absolute paths to the connectors binary, its configuration file, and its LocalVault state directory.

```toml
[connectors]
binary = "/opt/connectors/bin/connectors"
config = "/Users/me/connectors/config.toml"
state_dir = "/Users/me/connectors/state"
accounts = ["work", "archive"]
```

For one account, use `account = "work"` in place of `accounts`. Each configured account appears as a stdio MCP server named `omb_conn_<account>`. Use account IDs that stay distinct when dots are replaced with underscores, since wrok Code applies that normalization to MCP tool names. OpenMyBot passes paths and account names to the hosts. The connectors process uses its vault to access credentials. Tool calls require approval before execution.

## macOS LaunchAgent

After initializing the data directory, run `openmybot service install` to configure automatic startup at sign-in. `openmybot service status` reports whether the file is installed, and `openmybot service uninstall` removes it. All three commands accept `--launch-agents-dir <dir>`. The default file is `$HOME/Library/LaunchAgents/com.acosmi.openmybot.plist`. Run `openmybot status` for daemon health. The service logs go to `logs/launchd.out.log` and `logs/launchd.err.log` under the data directory.

See [中文说明](README.zh-CN.md), [compatibility evidence](compat/README.md), and [host package](plugin/README.md). This development surface has not completed product release validation.
