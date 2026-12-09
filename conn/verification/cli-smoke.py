#!/usr/bin/env python3
"""Smoke-test the delivered CLI across HTTPS MCP (2025-11-25 & 2026-07-28), mcp-stdio, and LocalVault."""

import json
import os
from pathlib import Path
import secrets
import select
import signal
import stat
import subprocess
import sys
import tempfile


def smoke_mcp_stdio(binary, state):
    proc = subprocess.Popen(
        [binary, "mcp-stdio", "--state-dir", str(state), "--read-only"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        def send(msg):
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()

        def recv():
            if not select.select([proc.stdout], [], [], 10)[0]:
                raise RuntimeError("mcp-stdio response timed out")
            line = proc.stdout.readline()
            assert line, "mcp-stdio closed stdout unexpectedly"
            return json.loads(line)

        send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "cli-smoke-stdio", "version": "0.1.0"},
            },
        })
        init_resp = recv()
        assert init_resp["id"] == 1 and "result" in init_resp

        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        list_resp = recv()
        tools = [t["name"] for t in list_resp["result"]["tools"]]
        assert tools == ["search_emails", "list_folders", "read_email"], f"unexpected tools: {tools}"

        send({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "list_folders", "arguments": {}},
        })
        call_resp = recv()["result"]
        assert call_resp.get("isError") is not True
        folders = json.loads(call_resp["content"][0]["text"])
        assert folders["account"] == "default" and len(folders["folders"]) == 3

        proc.stdin.close()
        proc.stdin = None
        _, stderr = proc.communicate(timeout=10)
        assert proc.returncode == 0, f"mcp-stdio exited {proc.returncode}: {stderr}"
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
            proc.stdin = None
        if proc.poll() is None:
            proc.kill()
            proc.communicate()


def main(binary):
    read = secrets.token_hex(32)
    write = secrets.token_hex(32)
    body = "m1_cli_body_canary_43b912"
    vault_secret = "m1-vault-canary-" + secrets.token_hex(12)

    def cli(*args, input_text=None):
        result = subprocess.run(
            [binary, *args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=12,
            check=True,
        )
        return json.loads(result.stdout)

    with tempfile.TemporaryDirectory(prefix="m1-cli-", dir="/tmp") as scratch:
        state = Path(scratch) / "state"

        # 1. Verify LocalVault CLI storage, 0600 permissions, and zero plaintext canary on disk.
        stored = cli(
            "account",
            "set-secret",
            "default",
            "--state-dir",
            str(state),
            input_text=vault_secret + "\n",
        )
        assert stored == {"account_id": "default", "status": "secret_stored"}
        assert stat.S_IMODE(os.stat(state).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(state / "vault.key").st_mode) == 0o600
        assert stat.S_IMODE(os.stat(state / "vault.enc").st_mode) == 0o600
        vault_bytes = (state / "vault.enc").read_bytes()
        assert vault_secret.encode() not in vault_bytes

        # 2. Verify mcp-stdio transport (--read-only) using the same ServerHandler.
        smoke_mcp_stdio(binary, state)

        # 3. Verify Streamable HTTP MCP (2025-11-25 & 2026-07-28), approval flow, and redaction.
        process = subprocess.Popen(
            [binary, "serve", "--state-dir", str(state), "--dev-self-signed"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            process.stdin.write(read + "\n" + write + "\n")
            process.stdin.close()
            process.stdin = None
            if not select.select([process.stdout], [], [], 10)[0]:
                raise RuntimeError("gateway did not report a local HTTPS endpoint")
            ready = json.loads(process.stdout.readline())
            assert ready["tls"] == "dev_self_signed"
            assert cli("doctor", "--state-dir", str(state))["mode"] == "synthetic"

            def endpoint(version):
                return ("--url", ready["url"], "--ca", ready["ca"], "--protocol", version)

            for version in ("2025-11-25", "2026-07-28"):
                result = cli("mcp-test", *endpoint(version), input_text=read + "\n")
                assert result == {"protocol": version, "tools": 3, "read": "ok"}

            def call(version, tool, arguments, auth):
                result = cli(
                    "call",
                    *endpoint(version),
                    tool,
                    input_text=auth + "\n" + json.dumps(arguments),
                )
                assert result.get("isError") is not True
                return json.loads(result["content"][0]["text"])

            prepared = call(
                "2026-07-28",
                "send_email",
                {
                    "mode": "prepare",
                    "message": {
                        "to": ["person@synthetic.invalid"],
                        "subject": "CLI test",
                        "body": body,
                    },
                },
                write,
            )
            assert prepared["status"] == "awaiting_approval"
            assert prepared["delivered"] is False
            operation = prepared["operation_id"]
            options = ("approvals", "--state-dir", str(state))
            preview = cli(*options, "preview", operation)
            assert preview["message"]["body"] == body
            assert cli(*options, "approve", operation)["status"] == "approved"
            for version in ("2025-11-25", "2026-07-28"):
                receipt = call(
                    version,
                    "send_email",
                    {"mode": "execute", "operation_id": operation},
                    write,
                )
                assert receipt["status"] == "submitted"
                assert receipt["delivered"] is True
            sent = call("2026-07-28", "search_emails", {"folder": "sent"}, read)
            assert len(sent["messages"]) == 1
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            try:
                stdout, stderr = process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise

        assert process.returncode == 0
        receipts = (state / "receipts.sqlite3").read_bytes()
        for canary in (read, write, body, vault_secret):
            assert canary not in stdout and canary not in stderr
            assert canary.encode() not in receipts

    print(
        "CLI smoke passed: LocalVault 0600 AEAD, mcp-stdio, HTTPS for both versions, preview, approval, one synthetic submission, and redaction."
    )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 verification/cli-smoke.py <connectors binary>")
    main(str(Path(sys.argv[1]).resolve()))
