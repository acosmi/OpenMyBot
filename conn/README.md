# 独立连接器网关 M0

网关在本机回环 HTTPS 上，通过同一个 /mcp 端点支持 Streamable HTTP MCP 2025-11-25 与 2026-07-28。它提供三个只读邮箱工具、草稿写入及逐次人工审批的模拟发信。**M0 的邮箱、草稿和投递均使用进程内合成适配器。**

## 运行

需要 Rust 1.98.0 和 Unix 本地套接字。macOS arm64 为本次验收环境。

~~~sh
cargo build --locked
python3 -B verification/cli-smoke.py target/debug/connectors
~~~

独立调试时，通过 stdin 向服务按顺序提供只读和写入两个令牌。状态目录默认为 .m0，目录与审批套接字分别使用 0700 和 0600 权限。

~~~sh
gateway_read_token=$(openssl rand -hex 32)
gateway_write_token=$(openssl rand -hex 32)
printf '%s\n%s\n' "$gateway_read_token" "$gateway_write_token" |
  target/debug/connectors serve --state-dir .m0 --port 8878 &
gateway_pid=$!
~~~

看到服务的启动回执后，在同一个终端执行以下检查。端口和 CA 路径也可从回执读取。

~~~sh
target/debug/connectors doctor --state-dir .m0
printf '%s\n' "$gateway_read_token" |
  target/debug/connectors mcp-test --protocol 2026-07-28 \
    --url https://127.0.0.1:8878/mcp --ca .m0/ca.pem
kill -INT "$gateway_pid"
unset gateway_read_token gateway_write_token
~~~

connectors call 同样从管道读入第一行令牌，随后读取 JSON 参数。可用验证脚本自动完成上述启动、调用和停机流程。

## 审批和记录

- send_email 使用 mode=prepare 和 message 准备发信，返回 operation_id 和 awaiting_approval。
- 在本机用 connectors approvals preview <operation_id> 查看冻结的内容，随后通过 approve 或 deny 作决定。预览包括抄送和密送。审批有效期为三分钟。
- 再调用 send_email，传入 mode=execute 和原 operation_id。重复请求返回已有回执。发送结果未知时保留待核对状态，后续调用沿用同一回执。
- 合成收件人 unknown@synthetic.invalid 模拟投递后丢失回执。收件箱的第二封合成邮件用于验证 Unicode 截断和不可信内容投影。
- Bearer 和 TLS 私钥留在内存。状态目录只保存公开 TLS 证书、套接字与由操作 ID 和状态组成的发信账本。重启废弃待批与已批未发的预览，将可能已开始的发送标记为 unknown。

## 复验

~~~sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
bash verification/run-wrokbot.sh ..
~~~

最后一项将固定提交归档到临时目录，链接原始 SafeRmcpClient 与 SafeDialer，分别验证现代协商及旧版回退。临时服务使用公开测试证书建立信任。原 checkout 仅用于 Git 只读归档。测试不需要数据库服务或真实邮箱账号。

本机实测结果见 [M0 验收记录](verification/M0.md)。
