# OpenMyBot host package

This Agent Plugins 1.0.0 package connects **wrok Code (formerly CrabCode)** to the local OpenMyBot daemon. Download the [v1.1.32 terminal build](https://github.com/acosmi/wrokcode/releases/tag/v1.1.32) from the [official release repository](https://github.com/acosmi/wrokcode) and check the [supported versions](../compat/README.md) before upgrading.

## Set up wrok Code

1. Put `openmybot` on the host process's `PATH`. Run the daemon as the same user and with the same data directory. Set `OPENMYBOT_DATA_DIR` in the host environment if you use a custom directory.
2. Bind the workspace with `openmybot bindings host wrokcode --workspace <absolute-directory>`. The configuration section is still `[hosts.crabcode]`.
3. Install this package once per machine. Both the root `mcp.json` and the manifest in `.crabcode-plugin/` start `openmybot mcp`, which defaults to the wrok Code binding. The skill under `skills/` describes the five tools.

## Validation and compatibility

Run `wrokcode plugin validate openmybot/plugin` from the repository root if the `wrokcode` launcher is on your `PATH`. For installations that provide only the original executable, run `crabcode plugin validate openmybot/plugin`. Both commands validate the manifest in `.crabcode-plugin/` offline. The root `plugin.json` and `mcp.json` are checked separately against the published 1.0.0 schemas during review. Loading the package in a live host remains unverified.

The server supports MCP 2025-11-25 through `initialize` and 2026-07-28 through `server/discover`. Clients must support one of these revisions.

DeepSeek Harness and Google Antigravity use `openmybot mcp --host dsh` and `openmybot mcp --host agy`, respectively. Neither has an accepted host version. See the [compatibility records](../compat/README.md) and [OpenMyBot setup guide](../README.md).
