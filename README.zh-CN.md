<p align="center">
  <img src=".github/assets/wrok-bot-banner.png" alt="OpenMyBot · Wrok Bot" width="100%">
</p>

<p align="right"><a href="https://openmybot.com"><strong>openmybot.com ↗</strong></a></p>

<h1 align="center">OpenMyBot</h1>

<p align="center">
  <b>在自己的电脑上运行 AI 智能体，安排任务，审批操作</b><br>
  Rust · 本地优先 · 源码公开 · 开发中
</p>

<p align="center">
  <a href="#源码目录"><img src="https://img.shields.io/badge/core-Rust-007ec6?style=flat-square" alt="Core: Rust"></a>
  <a href="#源码目录"><img src="https://img.shields.io/badge/desktop-Tauri-00897b?style=flat-square" alt="Desktop: Tauri"></a>
  <a href="#源码目录"><img src="https://img.shields.io/badge/data-PostgreSQL-149954?style=flat-square" alt="Data: PostgreSQL"></a>
  <a href="#当前进度"><img src="https://img.shields.io/badge/status-In%20development-68448b?style=flat-square" alt="Status: in development"></a>
  <br>
  <a href="IMPLEMENTATION_LEDGER.md"><img src="https://img.shields.io/badge/evidence-implementation%20ledger-e65100?style=flat-square" alt="Implementation ledger"></a>
  <a href="https://wrokbot.com"><img src="https://img.shields.io/badge/main%20site-wrokbot.com-0052d9?style=flat-square" alt="Official website: wrokbot.com (primary)"></a>
  <a href="https://wrok.si"><img src="https://img.shields.io/badge/website-wrok.si-00897b?style=flat-square" alt="Official website: wrok.si"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Community%201.0-4c6ef5?style=flat-square" alt="Community Use License 1.0"></a>
</p>

<p align="center"><a href="README.md">English</a> | <strong>简体中文</strong></p>

快速开始: [日本語](openmybot/QUICKSTART.ja.md) · [한국어](openmybot/QUICKSTART.ko.md) · [Español (Latinoamérica)](openmybot/QUICKSTART.es-419.md) · [Português (Brasil)](openmybot/QUICKSTART.pt-BR.md)

OpenMyBot 让你通过命令行或 MCP 插件，把任务交给本机已有的智能体。你可以安排它每个工作日早上整理消息，设置免打扰时段，在它请求权限时查看操作内容并决定是否批准。

[命令与配置](openmybot/README.zh-CN.md) · [宿主兼容性](openmybot/compat/README.md) · [MCP 插件](openmybot/plugin/README.md) · [许可与声明](#许可与声明)

## 从本机开始

1. **安装 wrok Code（原 CrabCode）。** 从[官方发版仓库](https://github.com/acosmi/wrokcode)下载适合你系统的 [v1.1.32 终端版](https://github.com/acosmi/wrokcode/releases/tag/v1.1.32)。OpenMyBot 当前仅支持已通过真机验证的 [1.1.27](openmybot/compat/crabcode/1.1.27.md) 和 [1.1.32](openmybot/compat/crabcode/1.1.32.md)。
2. **配置本地服务。** 按照[配置指南](openmybot/README.zh-CN.md)准备 PostgreSQL 17 和宿主程序。守护进程在本机管理任务和运行记录。调用外部模型或连接器时，请留意发往相应服务的数据。
3. **安排任务。** 启动守护进程后，用 `openmybot bindings list` 找到已启用的发送者绑定，再用[定时器](openmybot/README.zh-CN.md#定时器)创建单次或周期任务。用 `openmybot status --run <run-id>` 查看进度和待审批的操作。

DeepSeek Harness（`dsh`）和 Google Antigravity（`agy`）已有驱动，尚无通过验证的版本，当前无法启动。目前仅 wrok Code 插件配置通过了离线校验，插件在真实宿主中的加载仍待验证。[兼容性记录](openmybot/compat/README.md)列出了各项验证范围。

## OpenMyBot 与 Wrok Bot

两个产品共用同一套 Rust 引擎。**OpenMyBot** 提供本地守护进程、CLI 和 MCP 接口。**Wrok Bot** 提供桌面端、服务端和 Web 工作台，移动客户端仍在开发。共享引擎支持智能体协作、浏览器和计算机操作，具体功能取决于产品入口和宿主版本。

## 当前进度

截至 2026 年 12 月 12 日，以下进展已合入主分支。详见[实现记录](IMPLEMENTATION_LEDGER.md)。

| 模块 | 已实现 | 仍待验证 |
| --- | --- | --- |
| OpenMyBot | 消息合并、审批指纹核对、本地定时任务、免打扰时段和 macOS 登录时自动启动 | 更多宿主版本的真机兼容性 |
| 消息与连接器 | Telegram 和飞书渠道插件，以及按账号接入的 [MCP 连接器](openmybot/README.zh-CN.md#连接器) | Telegram 和飞书真实账号的完整收发流程 |
| Wrok Bot 桌面端 | 工作台、会话管理、模型连接和本机确认流程 | 签名应用中的模型调用、原生认证和无障碍操作 |
| 数据与恢复 | 本地 PostgreSQL、会话历史清理和数据库恢复流程 | 真机安装、升级和跨账号恢复演练 |
| 浏览器与计算机操作 | 画面传输、控制权限和输入处理 | 实际操作、人工接管、停止和故障恢复 |
| 移动客户端 | 共享页面、Web 预览及 iOS 和 Android 资源编译 | 设备绑定、原生安装及真机测试 |

## 发布条件

Wrok Bot 首版优先面向 macOS，尚未完成发布验收。发布前需在真实 Mac 上用签名安装包验证启动、模型连接、凭据保护、数据恢复和操作接管。Apple Silicon、Intel 及其他平台的支持范围以实际测试结果为准。

## 源码目录

- [openmybot/](openmybot/README.zh-CN.md) 包含命令说明、插件包和兼容性记录。
- [conn/](conn/README.md) 包含独立的连接器网关和钉钉渠道插件。
- `crates/`：领域、应用、基础设施、桌面、服务端、UI 和测试工具。
- `apps/wrok-bot-mobile/`：移动客户端源码。
- `examples/`：示例应用配置。
- `fixtures/`：确定性测试数据和资源契约。
- `tools/`：依赖检查与构建工具版本配置。

Rust 工具链由 `rust-toolchain.toml` 固定，Rust 依赖由 `Cargo.lock` 锁定。原生库要求因平台而异；CI 工作流记录 Linux 构建依赖，`.cargo/config.toml` 配置 macOS 库搜索路径。

## 服务端传输

服务端监听 `127.0.0.1`，本机单用户运行使用 `--local`。远程部署必须使用同机 TLS 反向代理，配置 HTTPS `WROK_BOT_PUBLIC_URL`，以及包含 64 位小写十六进制字符的 `WROK_BOT_TLS_PROXY_SECRET`。

代理须丢弃客户端传入的 `x-wrok-bot-proxy-secret`、`x-forwarded-proto`、`x-forwarded-host`，分别重新设置唯一的共享秘密、`https` 和公共 URL 的精确 authority（含显式配置的端口），且只转发实际通过 HTTPS 到达的请求。秘密仅保存在代理与后端，不得放进浏览器代码或客户端请求。仅声明公共 URL 不构成请求授权。未经核验的请求只能读取健康诊断，readiness 返回 503，登录与业务路由不可用。服务端本身不提供直接 TLS listener。

### MCP 凭据撤销与恢复

断开 MCP 连接先让本地凭据失效，厂商侧撤销可能仍待完成。须保留撤销记录，服务才能按原服务器及凭据上下文继续补偿。出现 `operator_required` 时，应在厂商管理界面撤销对应凭据并核实结果，再重新连接。不得删除撤销记录、重建同名服务器替换原身份，或恢复旧凭据来消除报错。

处于 pending 或 unknown 的 OAuth 刷新操作同样会阻止旧凭据复用，不会因超时或配置回退自动清除。须显式重连取得新凭据，旧操作仍保留供查证；若厂商可能继续接受旧凭据，也应在厂商侧撤销。本地断开或重连成功，不代表厂商撤销已经完成。

## 本地检查

```sh
cargo fmt --all -- --check
cargo test -p "*-testkit" --features xtask --bin xtask
cargo xtask parity-check --fixtures-only
cargo xtask recount --fixtures-only
cargo xtask i18n-check
cargo xtask design-lint
```

两条 `--fixtures-only` 命令只检查公开 fixture 台账及其六项登记计数。复算由固定的 Rust YAML 解析器执行精确已知查询，不需要 Python 或 PyYAML；结果不代表迁移 parity、overlay 或产品准入通过。省略该参数时必须提供九份迁移账本、overlay 和 fixture 台账，缺一即失败；完整复算还可通过 `--require-upstream` 要求固定上游检出。

提交前安装本地发布检查，需要 Python 3 和 Gitleaks：

```sh
python3 tools/repository_guard.py install
```

检查会在提交前检查暂存内容，在推送前检查待发布的完整历史。GitHub Actions 保持手动触发。

## 许可与声明

本项目公开源码，第一方代码和材料适用 [Wrok Bot / OpenMyBot 社区使用许可 1.0](LICENSE)。以下为摘要，使用范围、登记要求和计算方式以许可全文为准。

| 使用场景 | 要求 |
| --- | --- |
| 个人非商业自用、非商业学习、教学和科研 | 免费，无需登记。 |
| 首次商用时，当月活跃用户少于 **1,000 人**，且滚动最近 **12 个月**相关营收低于 **人民币 100 万元** | 首次商用前按许可要求发出登记邮件即可免费开始，无需等待回复。适用于内部部署、专业服务和在线服务（含收费 SaaS）。 |
| 首次商用前已达到任一门槛 | 须先取得书面商业授权。 |
| 已登记后首次达到任一门槛 | 从达到门槛当天起，可在已登记的业务范围内继续免费运营 **60 个自然日**。请在此期间联系权利人。如需继续，须在期满前取得书面授权或双方书面确认的延期，否则应在期满时停止商用。 |
| 向第三方分发、再许可或出售软件或修改版，包括源码、二进制、容器镜像或安装包 | 无论用户数或营收，均须事先另行取得书面授权。依法可分享且不含本软件的报告、分析结果等成果可以交付。 |

登记、申请授权或协商延期，请发邮件至 <bot@wrokbot.com>、<bot@openmybot.com> 或 <fuwu@acosmi.com>，任选其一。若收到退信，请核对地址或改投另一邮箱。登记邮件所需信息见 [LICENSE 末尾](LICENSE)。

本项目在产品与技术规划中参考了 Grok Bot 和[开源终端项目](https://github.com/acosmi/CrabCode-TUI)。第三方代码、字体、图标等资源适用各自的许可，详见 [NOTICE](NOTICE) 和 [SPDX 来源记录](provenance/sources.spdx.json)。本项目与所列第三方无从属、认证或背书关系。
