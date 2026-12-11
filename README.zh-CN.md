<p align="center">
  <img src=".github/assets/wrok-bot-banner.png" alt="OpenMyBot · Wrok Bot" width="100%">
</p>

<h1 align="center">OpenMyBot</h1>

<p align="center">
  <b>AI 员工 / 数字队友平台 · 能独立干活的 AI 同事</b><br>
  基于 Rust 构建 · 首版面向 macOS · 开发验证中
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
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Custom-4c6ef5?style=flat-square" alt="License terms"></a>
</p>

<p align="center"><a href="README.md">English</a> | <strong>简体中文</strong></p>

OpenMyBot 是一个开源的 Grok Bot 替代方案，通过 CLI、MCP 插件或嵌入任何智能体（Agent）的方式，共享 wrokBot 的核心智能体协作（Agent collab）与浏览器及计算机操作（browser computer use）能力。

- **自带智能体。** 运行在你已经装好的智能体宿主上，现为 wrokCode（原CrabCode）、DeepSeek Harness（`dsh`）与 Google Antigravity（`agy`）；也可以通过 MCP 插件或嵌入，接进任何智能体。
- **本地优先。** 所有运行都由本机的一台前台守护进程管理。记录、密钥和事件都保存在本机数据目录的私有 PostgreSQL 集群里，而不是云端。
- **浏览器与计算机操作。** 共享 wrokBot 的核心能力：智能体协作与浏览器及计算机操作，通过 CLI、MCP 插件或嵌入智能体的方式使用。

官方网站：[wrokbot.com](https://wrokbot.com)（主域名）· [wrok.si](https://wrok.si)。

## Grok Bot、Muse、dots 和 Cue 的开源替代方案

Grok Bot、Muse、dots、Cue 和 Instinct 都是封闭的个人智能体产品，电脑和用户数据留在厂商一侧。OpenMyBot 是这种模式的开源版本：通过 CLI、MCP 插件或嵌入任何智能体，共享 wrokBot 的核心能力。源码在本仓库公开，许可条款见 [LICENSE](LICENSE)。如果你正在找 Grok Bot、Muse、dots、Cue 或 Instinct 的替代方案，就是这个项目。

| 正在寻找 | 它是什么 | OpenMyBot 有何不同 | 阅&nbsp;读&nbsp;更&nbsp;多 |
| --- | --- | --- | --- |
| Grok Bot 替代方案 | Grok Bot 是 xAI 的 AI 队友，在 xAI 云端的电脑上干活，随 The X Subscription 提供，用量来自每周额度池。 | 跑在你自己的机器上；宿主自带，不限一家模型；没有订阅和额度池。 | [命令](openmybot/README.zh-CN.md) |
| Muse 替代方案 | Muse 是 Meta 的个人智能体，跑在 Meta 云端的专属 Linux 虚拟机里，那台虚拟机还替你保管已连接服务的登录。 | 数据和密钥留在本机的数据目录，不交给厂商的云端虚拟机。 | [命令](openmybot/README.zh-CN.md) |
| dots 替代方案 | dots 是 OpenAI 在 ChatGPT 里的常驻智能体，每个 dot 有自己的云端电脑、浏览器和邮箱。 | 不用满足某档套餐；干活的是你自己电脑上已有的宿主。 | [兼&nbsp;容&nbsp;性&nbsp;证&nbsp;据](openmybot/compat/README.md) |
| Cue 替代方案 | Cue 是 Manus 的智能体，仅限受邀加入，每个智能体有自己的手机号、邮箱和钱包。 | 无需邀请；权限请求由你批准或拒绝，密钥在本机随机生成。 | [宿主包](openmybot/plugin/README.md) |
| Instinct 替代方案 | Instinct 是 Spear Street Technology 的邀请制云端个人助理，把你的密码保存在云端电脑上。 | 密码和记录只存本机；运行需要权限时才向你请求批准。 | [命令](openmybot/README.zh-CN.md) |

## Wrok Bot 共享同一套底座

Wrok Bot 与 OpenMyBot 共享同一套底座：wrokBot 引擎。Wrok Bot 是基于它装配的桌面与服务端产品，一个使用 Rust 构建的 AI 员工 / 数字队友平台，定位为“能独立干活的 AI 同事”。平台包含桌面宿主、服务端、Web 界面和开发中的移动客户端。项目目前处于开发验证阶段，首版优先面向 macOS。

从“当前进度”开始的以下章节，描述的是 Wrok Bot 的产品面。

## 当前进度

状态更新：2026-10-16。以下依据当前 v7 基线与已发布主线；分项测试通过不代表安装包或完整产品已经验收。

| 模块 | 当前情况 | 首版仍需完成 |
| --- | --- | --- |
| 工作台与界面 | 品牌、频道、同事、技能、记忆、管理及会话界面已有实现；已有定向 UI 测试和 Web 构建验证。已合并的浏览器旅程覆盖未设置语言时跟随系统语言、所有者离开时取消名册读取，以及语言变更后刷新未知事实 | macOS 实际窗口的完整操作、键盘与可访问性验收；参考像素、原生窗口和生产验收仍开放 |
| 本机服务与数据 | 本地服务、PostgreSQL、会话与数据持久化已有分项验证。经授权可停止一条线程历史；其后在该已关闭历史上的上下文读取、自定义启动、工具效果、显式保存和带来源记忆均被拒绝。该历史上的在途运行由系统动作排空。本机 macOS 宿主已有停止窗口及相关时限用例的定向检查。已实现已关闭历史持久副本的有界清除、完成后读取不可见，以及已删除线程的维护 CLI；已有定向证据保留其对应的已合入候选归属 | 完整 GUI 历史停止／清除入口、干净安装、凭据访问、稳定启动退出、升级与完整恢复。清除之后的恢复及完整签名产品验收仍待完成 |
| 模型接入 | 自定义连接管理、持久化的自定义目录，以及当前库自定义 v2 的接受、快照、上下文和启动已有有限实现；共享推理已有实现。SDK 授权、注册和分发已有有限交付；网关传输仍待组合验收 | 网关、账户桥接、自定义模型的选择、真实对话、工具、取消和恢复闭环。这三项来源的就绪状态尚未建立 |
| 系统确认与授权 | 本机确认状态机、窗口生命周期及相关测试已有实现 | 正式签名 App 上的原生认证、取消、锁屏和睡眠验证 |
| 浏览器与电脑操作 | Engine、画面传输、控制权限与输入已有分项实现 | 产品内真实操作、人工接管、停止和故障恢复的完整验证 |
| 移动客户端 | 共享页面源码和本地 Web 预览可用，已有 iOS/Android 资源编译记录 | 真实账户、设备绑定、原生安装及各平台真机验收；不计入 macOS 首版完成范围 |

## 发布条件

**当前交付目标：macOS 首版，发布验收尚未完成。** 先前九月的估算不构成已经验证的交付承诺；新的日期须以剩余产品流程和签名安装包的验收证据为依据。

首版目标是可安装的 macOS 产品，完成工作台与 AI 工具、浏览器操作与接管、原生电脑操作与停止三类核心使用流程，并验证模型接入、凭据保护、数据恢复和安装启动。

当前首版尚未完成。线程历史的关闭、排空和有界清除，并不完成安装、凭据保护、恢复或签名应用验收。发布前仍需通过真实签名安装包、实际模型服务和 macOS 真机的组合验收。Apple Silicon 与 Intel 的支持范围以实际验证结果为准。Windows、Linux 和移动端后续分别验证并公布进展。

## 源码目录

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
cargo test -p openbot-testkit --features xtask --bin xtask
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

个人非商业自用、学习，以及高校等机构的非商业教学和科研，均可免费使用，无需登记。

小规模商用请在首次商用前发送一封登记邮件，发出即可开始。月活跃用户少于 **1,000 人**，且最近 **12 个月**相关产品或服务的营收低于**人民币 100 万元**时，可免费用于内部部署或运营收费在线服务。已登记的业务达到任一门槛后，有 **60 个自然日**取得书面授权或商定书面延期。首次商用前已达线，或要向客户交付本软件、镜像或安装包的，请先取得书面授权。

登记、授权与延期可发至 <bot@wrokbot.com>、<bot@openmybot.com> 或 <fuwu@acosmi.com>，任选其一。登记内容、统计口径和完整条款见 [LICENSE](LICENSE)。

项目参考 grok bot 与 open bot，并结合开源项目 crabcode-tui 进行产品与技术规划。第三方声明见 [NOTICE](NOTICE)，相关代码、字体、图标等资源保留各自许可证。
