# Compatibility evidence

## wrok Code (formerly CrabCode)

OpenMyBot accepts the versions in the [host compatibility list](wrokcode/accepted.json). For a new installation, download the [v1.1.32 terminal build](https://github.com/acosmi/wrokcode/releases/tag/v1.1.32) from the [official release repository](https://github.com/acosmi/wrokcode). Check this list before upgrading to a [newer release](https://github.com/acosmi/wrokcode/releases).

| Version | Real-machine verification |
| --- | --- |
| [1.1.32](wrokcode/1.1.32.md) | Passed and currently accepted |
| [1.1.27](wrokcode/1.1.27.md) | Passed and currently accepted |
| [1.1.16](wrokcode/1.1.16.md) | Historical record only. Another successful recheck is required before this version can run again. |

Use `--host wrokcode` in the CLI. Compatibility records are stored in `wrokcode/`. The configuration section remains `[hosts.crabcode]`, and historical CLI output retains the name `crabcode`. The [host plugin](../plugin/README.md) has passed offline validation for wrok Code only. Loading the plugin in a live host still needs verification.

## Other hosts and channels

DeepSeek Harness (`dsh`) and Google Antigravity (`agy`) currently have empty compatibility lists. Both drivers refuse to start a run before sending input to the host. Each version must pass gates G1 to G6 on a real machine before it can be added.

- [DeepSeek Harness](dsh/accepted.json) requires a record in `dsh/<version>.md`. Each entry includes `gate_sha256`, the SHA-256 manifest digest of the compiled-in gate files.
- [Google Antigravity](agy/accepted.json) requires a record in `agy/<version>.md`.

Channel verification with real accounts is pending. The [Feishu long-connection protocol](feishu/long-connection.md) describes the implementation. No channel version has been accepted. A running local daemon alone does not establish channel, model or MCP compatibility.

## Grok Bot

Grok Bot reads Agent Plugins packages. Compatibility remains unverified until the owner records a real-machine check in `grokbot/<version>.md` using the same layout as the wrok Code records.

1. **G1** — The host accepts the package directory during plugin installation.
2. **G2** — The host starts the stdio server from `mcp.json` and `openmybot mcp` negotiates 2026-07-28 or 2025-11-25.
3. **G3** — The host lists the five `wrok_*` tools.
4. **G4** — The host loads the `openmybot` skill.
5. **G5** — The host registers the server once even though `.crabcode-plugin/` is also present.

See the [OpenMyBot entry point](../README.md) for the currently available commands.
