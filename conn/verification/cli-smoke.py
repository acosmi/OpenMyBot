#!/usr/bin/env python3
"""Smoke-test the delivered CLI against its own loopback synthetic gateway."""

import json
from pathlib import Path
import secrets
import select
import signal
import subprocess
import sys
import tempfile


def main(binary):
    read = secrets.token_hex(32)
    write = secrets.token_hex(32)
    body = "m0_cli_body_canary_43b912"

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

    with tempfile.TemporaryDirectory(prefix="m0-cli-", dir="/tmp") as scratch:
        state = Path(scratch) / "state"
        process = subprocess.Popen(
            [binary, "serve", "--state-dir", str(state)],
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
            assert cli("doctor", "--state-dir", str(state))["mode"] == "synthetic"

            def endpoint(version):
                return ("--url", ready["url"], "--ca", ready["ca"], "--protocol", version)

            for version in ("2025-11-25", "2026-07-28"):
                result = cli("mcp-test", *endpoint(version), input_text=read + "\n")
                assert result == {"protocol": version, "tools": 3, "read": "ok"}

            def call(version, tool, arguments, auth):
                result = cli(
                    "call", *endpoint(version), tool,
                    input_text=auth + "\n" + json.dumps(arguments),
                )
                assert result.get("isError") is not True
                return json.loads(result["content"][0]["text"])

            prepared = call("2026-07-28", "send_email", {
                "mode": "prepare",
                "message": {"to": ["person@synthetic.invalid"], "subject": "CLI test", "body": body},
            }, write)
            assert prepared["status"] == "awaiting_approval"
            operation = prepared["operation_id"]
            options = ("approvals", "--state-dir", str(state))
            preview = cli(*options, "preview", operation)
            assert preview["message"]["body"] == body
            assert cli(*options, "approve", operation)["status"] == "approved"
            for version in ("2025-11-25", "2026-07-28"):
                receipt = call(version, "send_email", {
                    "mode": "execute", "operation_id": operation,
                }, write)
                assert receipt["status"] == "submitted"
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
        for canary in (read, write, body):
            assert canary not in stdout and canary not in stderr
            assert canary.encode() not in receipts

    print("CLI smoke passed: HTTPS for both versions, preview, approval, one synthetic submission, and redaction.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 verification/cli-smoke.py <connectors binary>")
    main(str(Path(sys.argv[1]).resolve()))
