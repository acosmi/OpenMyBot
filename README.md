<p align="center">
  <img src=".github/assets/wrok-bot-banner.png" alt="OpenMyBot · Wrok Bot" width="100%">
</p>

<p align="right"><a href="https://openmybot.com"><strong>openmybot.com ↗</strong></a></p>

<h1 align="center">OpenMyBot</h1>

<p align="center">
  <b>Run AI agents on your computer, schedule tasks and review requests</b><br>
  Rust · Local first · Source available · In development
</p>

<p align="center">
  <a href="#source-layout"><img src="https://img.shields.io/badge/core-Rust-007ec6?style=flat-square" alt="Core: Rust"></a>
  <a href="#source-layout"><img src="https://img.shields.io/badge/desktop-Tauri-00897b?style=flat-square" alt="Desktop: Tauri"></a>
  <a href="#source-layout"><img src="https://img.shields.io/badge/data-PostgreSQL-149954?style=flat-square" alt="Data: PostgreSQL"></a>
  <a href="#current-progress"><img src="https://img.shields.io/badge/status-In%20development-68448b?style=flat-square" alt="Status: in development"></a>
  <br>
  <a href="IMPLEMENTATION_LEDGER.md"><img src="https://img.shields.io/badge/evidence-implementation%20ledger-e65100?style=flat-square" alt="Implementation ledger"></a>
  <a href="https://wrokbot.com"><img src="https://img.shields.io/badge/main%20site-wrokbot.com-0052d9?style=flat-square" alt="Official website: wrokbot.com (primary)"></a>
  <a href="https://wrok.si"><img src="https://img.shields.io/badge/website-wrok.si-00897b?style=flat-square" alt="Official website: wrok.si"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Community%201.0-4c6ef5?style=flat-square" alt="Community Use License 1.0"></a>
</p>

<p align="center"><strong>English</strong> | <a href="README.zh-CN.md">简体中文</a></p>

Quick start: [日本語](openmybot/QUICKSTART.ja.md) · [한국어](openmybot/QUICKSTART.ko.md) · [Español (Latinoamérica)](openmybot/QUICKSTART.es-419.md) · [Português (Brasil)](openmybot/QUICKSTART.pt-BR.md)

OpenMyBot connects the agents you already run on your computer to a CLI and an MCP plugin. You can schedule a weekday morning digest, set quiet hours for notifications, and review what an agent wants to do before approving a permission request.

[Commands and setup](openmybot/README.md) · [Host compatibility](openmybot/compat/README.md) · [MCP plugin](openmybot/plugin/README.md) · [License](#license-and-acknowledgements)

## Get started locally

1. **Install wrok Code (formerly CrabCode).** Download the [v1.1.32 terminal build](https://github.com/acosmi/wrokcode/releases/tag/v1.1.32) for your platform from the [official release repository](https://github.com/acosmi/wrokcode). OpenMyBot currently accepts only [1.1.27](openmybot/compat/crabcode/1.1.27.md) and [1.1.32](openmybot/compat/crabcode/1.1.32.md). Both passed real-machine checks.
2. **Set up the local service.** Follow the [setup guide](openmybot/README.md) to configure PostgreSQL 17 and the host executable. The daemon manages tasks and run history locally. Check what data your models and connectors send to external services.
3. **Schedule a task.** With the daemon running, use `openmybot bindings list` to find an active sender binding for your [one-time or recurring timer](openmybot/README.md#timers). Run `openmybot status --run <run-id>` to check progress and review pending requests.

Drivers exist for DeepSeek Harness (`dsh`) and Google Antigravity (`agy`). Neither has an accepted version yet, so both are currently blocked from starting. Only the wrok Code plugin configuration has passed offline validation. Loading the plugin in a live host remains unverified. See the [compatibility records](openmybot/compat/README.md) for the scope of each check.

## OpenMyBot and Wrok Bot

Both products share a Rust engine. **OpenMyBot** provides a local daemon, CLI and MCP interface. **Wrok Bot** provides desktop, server and web interfaces, with a mobile client in development. The shared engine supports agent collaboration, browser interaction and computer control. Available features depend on the product and host version.

## Current progress

As of December 12, 2026, the following changes have landed on the main branch. See the [implementation ledger](IMPLEMENTATION_LEDGER.md) for individual pull requests.

| Area | Implemented | Still to verify |
| --- | --- | --- |
| OpenMyBot | Message batching, approval fingerprint checks, local timers, quiet hours and startup at macOS login | Additional host versions on real machines |
| Messaging and connectors | Telegram and Feishu channel plugins and [account-specific MCP connectors](openmybot/README.md#connectors) | End-to-end delivery with real Telegram and Feishu accounts |
| Wrok Bot desktop | Workbench, conversation management, model connections and local confirmations | Live model calls, native authentication and accessibility in a signed app |
| Data and recovery | Local PostgreSQL, history cleanup and database restore workflows | Installation, upgrades and a two-account recovery rehearsal on hardware |
| Browser and computer interaction | Screen streaming, control permissions and input handling | Live interaction, manual takeover, stopping and recovery from failures |
| Mobile client | Shared pages, web previews and resource builds for iOS and Android | Device pairing, native installation and testing on physical devices |

## Release readiness

The first Wrok Bot release targets macOS. Release validation is still in progress. A signed installer must pass checks on physical Macs for startup, model connections, credential protection, data recovery and manual takeover. Support for Apple Silicon, Intel and other platforms will reflect actual test results.

## Source layout

- [openmybot/](openmybot/README.md) contains command documentation, the host plugin and compatibility records.
- [conn/](conn/README.md) contains the standalone connector gateway and the DingTalk channel plugin.
- `crates/`: domain, application, infrastructure, desktop, server, UI, and test tools.
- `apps/wrok-bot-mobile/`: mobile client source.
- `examples/`: sample application configuration.
- `fixtures/`: deterministic test data and asset contracts.
- `tools/`: dependency checks and build tool version configuration.

The Rust toolchain is pinned in `rust-toolchain.toml`, and Rust dependencies are locked in `Cargo.lock`. Native library requirements vary by platform. The CI workflow records Linux build dependencies, while `.cargo/config.toml` configures macOS library search paths.

## Server transport

The server listens on `127.0.0.1`. Local single-user operation uses `--local`. Remote deployments require a TLS reverse proxy on the same machine, an HTTPS `WROK_BOT_PUBLIC_URL`, and `WROK_BOT_TLS_PROXY_SECRET` containing 64 lowercase hexadecimal characters.

The proxy must discard incoming `x-wrok-bot-proxy-secret`, `x-forwarded-proto`, and `x-forwarded-host` values, then set exactly one of each: the shared secret, `https`, and the exact authority from the public URL (including an explicitly configured port). Forward only requests that arrived over HTTPS. Keep the secret private to the proxy and backend; never put it in browser code or client requests. A public URL alone does not authorize a request. Unverified requests receive only health diagnostics, with readiness returning 503; authentication and business routes remain unavailable. The server does not provide a direct TLS listener.

### MCP credential revocation recovery

Disconnecting an MCP connection invalidates its local credentials first. Vendor revocation may still be pending; keep the retained revocation record so the service can retry with the original server and credential context. An `operator_required` result requires revoking the credential in the vendor's own administration interface and checking the outcome there before reconnecting. Do not delete revocation records, recreate a same-name server to replace their identity, or restore old credentials to make an error disappear.

A pending or unknown OAuth refresh operation also blocks reuse of that credential. It is not cleared by a timeout or a configuration rollback. Reconnect explicitly to obtain a new credential; the old operation remains available for reconciliation. If the vendor may still accept the old credential, revoke it there as well. A successful local disconnect or reconnect does not prove that vendor revocation completed.

## Local checks

```sh
cargo fmt --all -- --check
cargo test -p "*-testkit" --features xtask --bin xtask
cargo xtask parity-check --fixtures-only
cargo xtask recount --fixtures-only
cargo xtask i18n-check
cargo xtask design-lint
```

The two `--fixtures-only` checks validate the public fixture manifest and its six declared queries. Recount uses the pinned Rust YAML parser for those exact queries; it does not require Python or PyYAML. They do not validate migration parity, overlay closure, or product readiness. Omitting `--fixtures-only` requires all nine migration ledgers, the overlay and fixture manifest, and fails when any required input is absent. Full recount can also require the fixed upstream checkout with `--require-upstream`.

Before committing, install the local publication checks. Python 3 and Gitleaks are required:

```sh
python3 tools/repository_guard.py install
```

The guard checks staged content before commits and the complete history being published before pushes. GitHub Actions remains manually triggered.

## License and acknowledgements

The source is available under the [Wrok Bot / OpenMyBot Community Use License 1.0](LICENSE) for first-party code and materials. The full license governs use, registration and how to count users and revenue.

| Use | Requirements |
| --- | --- |
| Noncommercial personal use, study, teaching and research | Free without registration. |
| First commercial use with fewer than **1,000 active users** in the current calendar month and less than **CNY 1 million** in relevant revenue over the **trailing 12 months** | Send the required registration email before starting. You can begin for free as soon as you send it. Eligible uses include internal deployments, professional services and online services, including paid SaaS. |
| Either threshold already reached before first commercial use | Obtain written commercial authorization in advance. |
| Either threshold first reached after registration | The registered use remains free for **60 calendar days**, starting on the day you reach the threshold. Contact the rights holder during this period. Obtain written authorization or a mutually agreed written extension before the period ends, or stop commercial use when it expires. |
| Distributing, sublicensing or selling the software or a modified version to third parties, including source, binaries, container images and installers | Obtain separate written authorization in advance regardless of user count or revenue. You may deliver results such as reports or analyses that you can lawfully share and that contain no part of the software. |

For registration, licensing or an extension, email any one of <bot@wrokbot.com>, <bot@openmybot.com> or <fuwu@acosmi.com>. If your message bounces, check the address or use another one on the list. See the end of [LICENSE](LICENSE) for the required registration details.

Product and technical planning draws on Grok Bot and the [open-source terminal project](https://github.com/acosmi/CrabCode-TUI). Third-party code, fonts, icons and other assets retain their respective licenses. See [NOTICE](NOTICE) and the [SPDX source records](provenance/sources.spdx.json). References to third parties imply no affiliation, certification or endorsement.
