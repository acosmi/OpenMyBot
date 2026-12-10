# 独立连接器网关（`conn/`）

独立嵌套 Cargo 工作区，共享同一套 `rmcp` `ServerHandler`，同时支持：
- **Streamable HTTP MCP**（`/mcp`，兼容 `2025-11-25` 与 `2026-07-28`，支持正式 WebPKI TLS 证书与 `--dev-self-signed` 本地开发模式）
- **Stdio MCP**（`connectors mcp-stdio`，免端口、免证书直接挂载本地编码宿主）

当前阶段（M2.4）已将 `conn/` 扩展为双成员独立嵌套 Cargo 工作区：
- **MCP 连接器网关（`connectors`）**：
  - 国内/通用 IMAP+SMTP（`ImapSmtpMailbox`）、Gmail REST API v1（`gmail_api`）与 Microsoft Graph Mail v1.0（`microsoft_graph`）共用同一套 5 工具邮箱契约，配备多账号配置、`0600` AEAD 加密凭据库（`LocalVault`，含 OAuth2 令牌自动刷新与原子轮转）、双模式发信保护（`host_delegated` / `gateway_enforced`）及直连诊断探针。
  - **`SafeOutbound` 防 SSRF 出站底座**与按配置启用的只读连接器：`fetch_url`（公开 HTTPS 网页/JSON 抓取与 HTML 隐藏文本清洗）、飞书文档/多维表格（`feishu_read_doc`、`feishu_list_bitable_records`）、Notion（`notion_read_page`、`notion_query_database`）以及阿里云只读运维（`aliyun_ecs_list_instances`、`aliyun_cms_get_metric`，自包含 `ACS3-HMAC-SHA256` 签名、强制 Region/Namespace 白名单与 RAM/STS 凭据隔离），均采用非敏感 TOML + `LocalVault` 凭据存储，输出严格限制在 `<= 20,000` Unicode 标量并附不可信数据标记。
- **钉钉 Stream 进程外渠道插件（`openmybot-channel-dingtalk`）**：位于 `conn/dingtalk-channel/`，提供符合 Agent Plugins 1.0.0 的 `plugin.json` 与纯出站（零监听端口）`openmybot-channel/1` 4 字节大端 stdio 帧插件二进制，严格遵守先提交 `accepted` 再回执平台与无审批语义边界。

## 预置邮箱服务商模板

配置文件（TOML）中的 `provider` 支持：
- `aliyun_qiye`（阿里企业邮：`imap.qiye.aliyun.com:993` / `smtp.qiye.aliyun.com:465`）
- `tencent_exmail`（腾讯企业邮/企微邮箱：`imap.exmail.qq.com:993` / `smtp.exmail.qq.com:465`）
- `netease_163` / `netease_126` / `netease_yeah` / `netease_qiye`（网易个人邮/企业邮，登录后自动先发规范 RFC 2971 `ID` 4 元组）
- `qq`（QQ 邮箱：`imap.qq.com:993` / `smtp.qq.com:465`）
- `gmail_app_password`（Gmail 应用专用密码：`imap.gmail.com:993` / `smtp.gmail.com:465`）
- `gmail_api`（Gmail REST API v1 + OAuth2 刷新轮转；最小权限按 `gmail.readonly` / `gmail.compose` / `gmail.send` 逐级放行）
- `microsoft_graph`（Microsoft Graph Mail v1.0 + Entra OAuth2 刷新轮转；按 `Mail.Read` / `Mail.ReadWrite` / `Mail.Send` 逐级放行）
- `custom`（自定义 IMAP `993` 隐式 TLS / SMTP `465` 隐式 TLS 或 `587` STARTTLS，拒绝明文连接）
- `synthetic`（进程内合成邮箱，用于离线回归与冒烟测试）

IMAP 适配要点：
- 内置 RFC 3501 §5.1.3 Modified UTF-7 目录编解码（如 `&g0l6P3ux-` ↔ `草稿箱`、`&XfJT0ZAB-` ↔ `已发送`）与 4 级角色识别（`SPECIAL-USE` → 模板提示 → 本地化名称 → 账号显式覆写）。
- 搜索采用只读 `EXAMINE` + 最新优先降序 `before_uid` 分页（有界 200 封窗口内存解码 RFC 2047 / `GB18030`）。
- 阅读先查 `BODYSTRUCTURE` 提取附件元信息，再仅对最佳正文节执行 `BODY.PEEK[<section>]<0.262144>`（上限 256 KiB），支持 `GB18030`/`GBK`/`GB2312`/`Big5`/`UTF-8` 解码与 HTML 隐藏文本清洗，严禁拉取大附件载荷，全程保持 `\Seen` 不变。
- 发信强制锁定 `From` 为账号邮箱并使用与 SQLite 账本一致的 `Message-ID`；仅在 `smtp_auto_saves_to_sent = false` 时补写一次 `Sent`；`DATA` 后断链记为 `unknown` 且绝不自动重发。

## 运行

需要 Rust 1.98.0 与 Unix 本地套接字。

~~~sh
cargo build --locked
python3 -B verification/cli-smoke.py target/debug/connectors
~~~

### 1. 录入授权码与直连诊断（无需先启动后台服务）

~~~sh
printf '%s\n' "$account_auth_code" |
  target/debug/connectors account set-secret work --state-dir .state

target/debug/connectors doctor work --config config.toml --state-dir .state
~~~

`doctor` 按序执行 6 步脱敏探针（`dns_resolve`、`imap_tls_handshake`、`imap_auth`、`imap_id_handshake`、`imap_folders`、`smtp_tls_and_auth`），以 `QUIT` 结束，零邮件发送。

### 2. Stdio MCP（本地宿主挂载）

~~~sh
target/debug/connectors mcp-stdio --config config.toml --state-dir .state --account work
~~~

### 3. HTTPS Streamable HTTP MCP

生产环境使用正式 WebPKI 证书与显式域名白名单：

~~~sh
printf '%s\n%s\n' "$gateway_read_token" "$gateway_write_token" |
  target/debug/connectors serve --config config.toml --state-dir .state --port 8878 \
    --tls-cert fullchain.pem --tls-key privkey.pem --allowed-host mail-gw.example.com
~~~

本地合成调试默认启用 `--dev-self-signed`（仅允许 `127.0.0.1` / `localhost`）：

~~~sh
gateway_read_token=$(openssl rand -hex 32)
gateway_write_token=$(openssl rand -hex 32)
printf '%s\n%s\n' "$gateway_read_token" "$gateway_write_token" |
  target/debug/connectors serve --state-dir .state --port 8878 --dev-self-signed &
gateway_pid=$!
target/debug/connectors doctor --state-dir .state
printf '%s\n' "$gateway_read_token" |
  target/debug/connectors mcp-test --protocol 2026-07-28 \
    --url https://127.0.0.1:8878/mcp --ca .state/ca.pem
kill -INT "$gateway_pid"
unset gateway_read_token gateway_write_token
~~~

### 4. 构建与打包钉钉 Stream 渠道插件（OpenMyBot）

~~~sh
cargo build --workspace --locked --release
mkdir -p /tmp/dingtalk-plugin/bin
cp dingtalk-channel/plugin.json /tmp/dingtalk-plugin/
cp target/release/openmybot-channel-dingtalk /tmp/dingtalk-plugin/bin/
# 在本地 OpenMyBot 中安装该插件目录：
# openmybot plugins add /tmp/dingtalk-plugin
~~~

## 复验

~~~sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-targets --all-features
cargo build --workspace --locked
bash verification/run-wrokbot.sh ..
~~~

验收记录见 [M0 验收记录](verification/M0.md)、[M1.1 验收记录](verification/M1.md)、[M2.1 验收记录](verification/M2_1.md)、[M2.2 验收记录](verification/M2_2.md)、[M2.3 验收记录](verification/M2_3.md) 与 [M2.4 验收记录](verification/M2_4.md)。
