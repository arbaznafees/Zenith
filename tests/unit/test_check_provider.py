"""Tests for `examples/check_provider.py` against a local mock upstream and Zenith gateway."""

import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict

import uvicorn

from zenith.core.engine import PolicyEngine
from zenith.gateway.app import GatewayConfig, create_app
from zenith.policies.loader import PolicyLoader
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector

ROOT = Path(__file__).resolve().parents[2]


def test_check_provider_script_passes_against_local_gateway(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "check-prov",
            "default_action": "BLOCK",
            "audit_log": str(audit_path),
            "tools": {
                "lookup_ticket": {
                    "tier1": {"rules": [{"id": "allow-lookup", "condition": "True", "action": "ALLOW"}]}
                }
            },
        }
    )
    priv = PrivacyPolicy.from_dict(
        {
            "default_action": "tokenise",
            "entities": {"EMAIL": "tokenise", "AADHAAR": "block"},
        }
    )
    prot = Protector(priv, vault=InMemoryVault(), tenant="check")
    eng = PolicyEngine(pol)

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        if req.get("tools"):
            return {
                "id": "cmpl-t",
                "object": "chat.completion",
                "created": 1700000000,
                "model": req.get("model", "gpt-4o-mini"),
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {"name": "lookup_ticket", "arguments": '{"id": "42"}'},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
            }
        return {
            "id": "cmpl-1",
            "object": "chat.completion",
            "created": 1700000000,
            "model": req.get("model", "gpt-4o-mini"),
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": "Hello from mock"}, "finish_reason": "stop"}
            ],
        }

    app = create_app(prot, eng, upstream=upstream, config=GatewayConfig(api_keys=["secret-check-key"]))
    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    port = server.servers[0].sockets[0].getsockname()[1]

    try:
        import os

        env = os.environ.copy()
        env["ZENITH_CHECK_BASE_URL"] = f"http://127.0.0.1:{port}/v1"
        env["ZENITH_CHECK_MODEL"] = "gpt-4o-mini"
        env["ZENITH_CHECK_API_KEY"] = "secret-check-key"
        env["ZENITH_CHECK_AUDIT_LOG"] = str(audit_path)

        res = subprocess.run(
            [sys.executable, str(ROOT / "examples" / "check_provider.py")],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert res.returncode == 0, res.stdout + res.stderr
        assert "PASS" in res.stdout
        assert "FAIL" not in res.stdout
        assert "secret-check-key" not in res.stdout
    finally:
        server.should_exit = True
        thread.join(timeout=3)
