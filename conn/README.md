# 独立连接器网关（`conn/`）

独立嵌套 Cargo 工作区，共享同一套 `rmcp` `ServerHandler`，同时支持：
- **Streamable HTTP MCP**（`/mcp`，兼容 `2025-11-25` 与 `2026-07-28`，支持正式 WebPKI TLS 证书与 `--dev-self-signed` 本地开发模式）
- **Stdio MCP**（`connectors mcp-stdio`，免端口、免证书直接挂载本地编码宿主）

当前阶段（M1.0）已完成多账号配置、本地 `0600` AEAD 加密凭据库（`LocalVault`）、双模式发信保护（`host_delegated` / `gateway_enforced`）及升级版 5 工具邮箱契约（最新优先降序分页、结构化过滤、完整信封/附件元数据与 `reply_to` 线程头）。真实 IMAP/SMTP 连接器将在下一阶段接入。

## 运行

需要 Rust 1.98.0 与 Unix 本地套接字。

~~~sh
cargo build --locked
python3 -B verification/cli-smoke.py target/debug/connectors
~~~

### 1. Stdio MCP（本地宿主挂载）

~~~sh
# 默认合成账号（host_delegated），或传入 --config / --account / --read-only
target/debug/connectors mcp-stdio --state-dir .state --read-only
~~~

### 2. HTTPS Streamable HTTP MCP

生产环境使用正式 WebPKI 证书与显式域名白名单：

~~~sh
printf '%s\n%s\n' "$gateway_read_token" "$gateway_write_token" |
  target/debug/connectors serve --config config.toml --state-dir .state --port 8878 \
    --tls-cert fullchain.pem --tls-key privkey.pem --allowed-host mail-gw.example.com
~~~

本地开发调试默认启用 `--dev-self-signed`（仅允许 `127.0.0.1` / `localhost`），通过管道依次向 stdin 提供只读和写入令牌：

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

### 3. 本地加密凭据库（`LocalVault`）

TOML 配置文件仅存放非敏感账号与作用域配置，严禁包含密码或令牌（未声明字段会被直接拒绝）。账号凭据通过管道写入 `0700` 状态目录下的 `0600` AEAD 密文库（`vault.key` + `vault.enc`，支持 `--key-stdin` 由 stdin 注入 32 字节主密钥而不落盘密钥文件，不触碰系统 Keychain）：

~~~sh
printf '%s\n' "$account_secret" |
  target/debug/connectors account set-secret work --state-dir .state
~~~

## 审批模式与幂等账本

SQLite 发信账本 `receipts.sqlite3` 仅记录 `(id, account_id, idempotency_key, payload_sha256, message_id, status)`，不落盘正文或凭据：

- **`host_delegated`**：单步 `send_email`，由宿主原生审批展示完整内容；按 `(account_id, idempotency_key)` 严格幂等防重并核对摘要，冲突返回 `idempotency_key_conflict`。
- **`gateway_enforced`**：保留 `prepare` → 本机 `connectors approvals preview/approve/deny` → `execute`；严格按 `account_id` 隔离操作。`denied` 与 `expired` 返回 `is_error = false` 且 `delivered = false`；仅回执丢失（`unknown`）返回 `is_error = true`。

## 复验

~~~sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
bash verification/run-wrokbot.sh ..
~~~

M0 实测记录见 [M0 验收记录](verification/M0.md)。
