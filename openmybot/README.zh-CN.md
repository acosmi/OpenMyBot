# OpenMyBot

快速开始: [日本語](QUICKSTART.ja.md) · [한국어](QUICKSTART.ko.md) · [Español (Latinoamérica)](QUICKSTART.es-419.md) · [Português (Brasil)](QUICKSTART.pt-BR.md)

OpenMyBot 通过本地守护进程、CLI 和 MCP 接口管理智能体任务，与 Wrok Bot 共用同一套 Rust 引擎。

**wrok Code（原 CrabCode）** 是当前支持的宿主。可在[官方发版仓库](https://github.com/acosmi/wrokcode)查看[全部版本](https://github.com/acosmi/wrokcode/releases)。首次使用 OpenMyBot，建议下载 [v1.1.32 终端版](https://github.com/acosmi/wrokcode/releases/tag/v1.1.32)。

**宿主兼容性**见[验证记录](compat/README.md)。OpenMyBot 目前仅接受通过真机验证的 1.1.27 和 1.1.32。DeepSeek Harness 和 Google Antigravity 已有驱动，但尚无获准运行的版本。本项目与所列第三方无从属、认证或背书关系。

基本命令包括 `openmybot init --pg-bin-dir <绝对目录>`、`openmybot daemon`、`openmybot status [--run <run-id>]`、`openmybot pair <渠道> --workspace <绝对目录> [--run-deadline <秒>] [--host <宿主>]`、`openmybot bindings list`、`openmybot bindings revoke <binding-id>`、`openmybot bindings reconfirm <binding-id>`、`openmybot bindings reset-thread <binding-id> --ack-unknown <run-id>`、`openmybot bindings receiver <渠道>`（按该渠道插件声明的每个凭据字段从标准输入读取一行）、`openmybot bindings host <宿主> --workspace <绝对目录> [--run-deadline <秒>]`、`openmybot approve <permission-id> [--expect-sha256 <hex-prefix>]`、`openmybot deny <permission-id>`、`openmybot cancel <run-id>`、`openmybot plugins list`、`openmybot plugins add <绝对目录>`、`openmybot plugins add --built-in <telegram|feishu>`（从与 `openmybot` 同目录发布的二进制安装第一方渠道插件）、`openmybot plugins remove <名称>` 和 `openmybot mcp [--host <宿主>]`。

命令行默认使用 wrok Code。显式选择时可用 `--host wrokcode`，也兼容 `wrok` 和 `crabcode`。配置文件仍使用 `[hosts.crabcode]`，其中 `binary` 填写实际可执行文件的绝对路径。其他宿主标识为 `dsh`（DeepSeek Harness）和 `agy`（Google Antigravity，也接受 `antigravity`）。

除 `openmybot mcp` 外，所有命令均接受 `--data-dir <绝对目录>` 与 `--json`；`openmybot mcp` 由宿主启动，经标准输入输出提供五个 MCP 工具，接受 `--data-dir <绝对目录>` 与 `--host <宿主>`，不接受 `--json`。数据目录依次取显式参数、`OPENMYBOT_DATA_DIR`、`$HOME/Library/Application Support/OpenMyBot`。

批准前可用 `openmybot --json status --run <run-id>` 查看许可请求的工具、输入摘要和完整的 `input_sha256`。确认后，执行 `openmybot approve <permission-id> --expect-sha256 <hex-prefix>`，填入指纹开头的 4 至 64 个小写十六进制字符。指纹不匹配时返回 `permission_hash_mismatch`，退出码为 4，许可请求仍保持未决。非法前缀的退出码为 2。`approve` 和 `deny` 成功后显示工具、输入摘要和指纹前 12 位。使用 `--json` 时，两条命令均返回 `permission_id`、`decision`、`tool_name`、`input_summary`、`input_sha256` 和 `expires_at`。

请在显式二进制目录中提供 PostgreSQL 17 的 `postgres` 和 `initdb`。构建共享服务端依赖还需要 xmlsec1、libxml2 与 OpenSSL。发布构建使用 `cargo build --release -p omb-cli -p omb-channels`，不要带 `--all-features`，否则测试专用参数会进入渠道插件二进制。初始化创建独立私有 PostgreSQL 集群和随机本地密钥。守护进程以前台方式监管该集群，通过当前用户身份及每次启动轮换的 token 保护 Unix socket。使用 SIGINT 或 SIGTERM 停止。

数据目录的 `config.toml` 以顶层 `workspace_roots` 数组列出允许的工作区目录，每个宿主各用一节 `[hosts.<宿主>]` 配置，其 `binary` 为该宿主可执行文件的绝对路径。未配置 `binary` 的宿主，其 run 的每次启动均以 `spawn_failed` 拒绝，对它的 `pair --host` 与 `bindings host` 回 `host_not_configured`。`workspace_roots` 写在 `[hosts.crabcode]` 内的旧布局以 `config_invalid` 拒绝。

总览报告进程、PostgreSQL、版本、部署、认证失败计数、渠道段与已安装的渠道插件。渠道以进程外渠道插件运行，由 `openmybot plugins add` 安装到数据目录，守护进程监管其进程。派发器、经渠道插件的成果外发、wrok Code、DeepSeek Harness（`dsh`，经 ACP stdio 与内嵌门控件）与 Google Antigravity（`agy`，经 ACP stdio 与隔离 `HOME` 启动前配置/钩子约束）的宿主驱动、`openmybot mcp` 以及 wrok Code 的插件配置已交付。每个宿主只运行其兼容窗口接受的版本；DeepSeek Harness 与 Google Antigravity 窗口在真机复验记录前为空。嵌入的装配包不代表模型可用。

## 渠道回复语言

先用 `openmybot bindings list` 找到对应的 `binding_id`。停止守护进程，在数据目录的 `config.toml` 中增加以下表，把示例 UUID 换成实际的小写、带连字符的绑定 ID，再重启守护进程。

```toml
[binding_locales]
"00000000-0000-4000-8000-000000000001" = "ja"
```

优先使用 `sender` 的明确设置，其次使用对应 `receiver` 的设置。要让配对成功消息也使用指定语言，请在配对前设置接收端。可选值：简体中文 `zh-CN`、英语 `en`、日语 `ja`、韩语 `ko`、拉美西语 `es-419`、巴西葡语 `pt-BR`。未设置时渠道仍使用简体中文，非法 ID 或语言值会阻止启动。终端可使用 `export OPENMYBOT_LOCALE=ja` 切换 `approve` 和 `deny` 人读回执的字段名，默认仍为英语。权限通知保持中文；不翻译模型回答、命令、JSON 或错误码。

更换语言并重启后，已经入队的结果及重试仍按首次入队语言发送。回退旧版前先排空队列，再移除新增配置表；旧程序会把尚未发送的运行结果按中文渲染，已生成的普通正文不变。

## 定时器

定时器通过已启用的发送者绑定提交提示词。用 `openmybot bindings list` 查询绑定 ID，再在守护进程运行时创建定时器。

```sh
openmybot timers add --binding <uuid> --name <name> (--cron <expr> | --at <rfc3339>) \
  [--tz <iana>] [--notify <always|on_signal|silent>] [--misfire <coalesce_latest|skip>] \
  [--max-runs <n>] --prompt <text>
openmybot timers list
openmybot timers pause <timer-id>
openmybot timers resume <timer-id>
openmybot timers remove <timer-id>
```

单次执行用 `--at` 指定含时区偏移的 RFC 3339 时间。重复执行用 `--cron` 传入带引号的五字段数字表达式，最长 4096 个 UTF-8 字节。例如 `'0 9 * * 1-5'` 表示在所选 IANA 时区的工作日 09:00 执行。默认值为 `--tz UTC`、`--notify on_signal` 和 `--misfire coalesce_latest`。时钟前拨时跳过缺失的本地时间，时钟回拨时选取重复时间第一次出现的时刻。

`openmybot timers list` 会自动读取全部分页并合并成一份列表。

停机或暂停后，`coalesce_latest` 最多补跑最近一次到期时刻。若记录的到期时刻已超过 60 秒，`skip` 会跳过积压的时刻。用 `--max-runs` 限制重复定时器的总执行次数。

用 `--notify always` 接收所有定时任务的成功结果，用 `--notify silent` 静默处理成功结果。默认的 `--notify on_signal` 只通知有信号的成功结果。摘要为空白、恰为 `NO_SIGNAL` 或含有 `[OMB_NO_SIGNAL]` 时视为无信号。设置巡检任务时，可以在提示词中要求宿主在没有发现可处理的问题时返回 `[OMB_NO_SIGNAL]`。

## 免打扰时段与通知间隔

用 `openmybot bindings list` 查询已启用的发送者绑定 ID，把所得 ID 用作下面的 `binding_id`。免打扰窗口使用 24 小时制和 IANA 时区。下面的例子跨越午夜，并让成功结果至少在该绑定上一条运行结果发出 900 秒后发送。

```sh
openmybot bindings notify-policy "$binding_id" --quiet-hours 22:00-07:00 \
  --tz Asia/Shanghai --min-interval 900
openmybot bindings notify-policy "$binding_id" --clear-quiet-hours --clear-min-interval
```

两项设置可以单独更新或清除。最小间隔的范围为 1 至 86,400 秒。成功结果同时受到免打扰时段和间隔限制时，等两项限制都解除后再投递。失败、需要对账的结果及许可请求仍可立即投递。

## 连接器

要在受支持的宿主中使用已配置的 connectors 账号，在 OpenMyBot 数据目录的 `config.toml` 添加顶层配置节，然后重启守护进程。为 connectors 可执行文件、配置文件与 LocalVault 状态目录填写绝对路径。

```toml
[connectors]
binary = "/opt/connectors/bin/connectors"
config = "/Users/me/connectors/config.toml"
state_dir = "/Users/me/connectors/state"
accounts = ["work", "archive"]
```

配置单个账号时，改用 `account = "work"`。每个账号会挂载为名为 `omb_conn_<account>` 的 stdio MCP 服务。wrok Code 会把 MCP 工具名中的点替换成下划线，请使用替换后仍互不相同的账号 ID。OpenMyBot 向宿主传入路径和账号名。凭据由 connectors 进程通过自己的保管库使用。工具调用在执行前须获得许可。

## macOS LaunchAgent

初始化数据目录后，运行 `openmybot service install` 配置下次登录时自动启动。`openmybot service status` 查看安装状态，`openmybot service uninstall` 移除配置。三条命令均支持 `--launch-agents-dir <目录>`，默认配置文件为 `$HOME/Library/LaunchAgents/com.acosmi.openmybot.plist`。使用 `openmybot status` 查看守护进程状态。日志位于数据目录下的 `logs/launchd.out.log` 和 `logs/launchd.err.log`。

另见 [English](README.md)、[兼容性证据](compat/README.md) 与 [宿主包](plugin/README.md)。该开发入口尚未完成产品发布验收。
