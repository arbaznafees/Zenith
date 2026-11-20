"""Integration tests for MCP JSON-RPC Stdio Proxy."""

import json
import pytest
from zenith.policies.loader import PolicyLoader
from zenith.proxy.mcp_stdio import MCPStdioProxy
from zenith.proxy.tty_prompt import set_test_prompt_override

MCP_POLICY_YAML = """
version: "1.0"
policy_id: "mcp-test-policy"
default_action: "BLOCK"

tools:
  run_shell_command:
    mode: "deterministic"
    tier1:
      rules:
        - id: "block-rm-rf"
          condition: "'rm -rf' in args.command"
          action: "BLOCK"
          message: "Recursive deletion is blocked."
        - id: "allow-ls"
          condition: "args.command.startswith('ls')"
          action: "ALLOW"

  request_payout:
    mode: "deterministic"
    tier1:
      rules:
        - id: "require-payout-approval"
          condition: "args.amount > 500"
          action: "REQUIRE_APPROVAL"
          approval:
            prompt: "Approve payout of ${args.amount}?"
            fallback: "BLOCK"
"""

policy = PolicyLoader.load_from_yaml_string(MCP_POLICY_YAML)
proxy = MCPStdioProxy(policy)


def test_mcp_proxy_allows_safe_tool_call():
    req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "run_shell_command",
            "arguments": {"command": "ls -la /var/log"},
        },
    }
    # Returns None because message is ALLOWED and forwarded to server
    res = proxy.handle_client_message(json.dumps(req))
    assert res is None


def test_mcp_proxy_blocks_malicious_tool_call():
    req = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "run_shell_command",
            "arguments": {"command": "rm -rf /"},
        },
    }
    res_str = proxy.handle_client_message(json.dumps(req))
    assert res_str is not None
    res = json.loads(res_str)
    assert res["jsonrpc"] == "2.0"
    assert res["id"] == 2
    assert "error" in res
    assert res["error"]["code"] == -32001
    assert "Recursive deletion is blocked" in res["error"]["message"]


def test_mcp_proxy_approval_flow():
    req = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "request_payout",
            "arguments": {"amount": 1000},
        },
    }
    # When user rejects
    set_test_prompt_override(lambda msg: False)
    res_str = proxy.handle_client_message(json.dumps(req))
    assert res_str is not None
    res = json.loads(res_str)
    assert "rejected by human operator" in res["error"]["message"]

    # When user approves
    set_test_prompt_override(lambda msg: True)
    res_str = proxy.handle_client_message(json.dumps(req))
    assert res_str is None  # Allowed and forwarded

    set_test_prompt_override(None)


def test_mcp_proxy_ignores_non_tool_calls():
    req = {"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}
    assert proxy.handle_client_message(json.dumps(req)) is None
