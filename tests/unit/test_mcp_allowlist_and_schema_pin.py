"""Tests for MCP tool allow-lists (with normalization) and inputSchema SHA-256 pinning."""

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from zenith.policies.loader import PolicyLoader
from zenith.proxy.mcp_stdio import MCPStdioProxy


def _make_policy(tmp_path: Path, mcp_cfg: Dict[str, Any] | None = None, default: str = "ALLOW") -> Any:
    data: Dict[str, Any] = {
        "version": "1.0",
        "policy_id": "mcp-allowlist-test",
        "default_action": default,
        "audit_log": str(tmp_path / "audit.jsonl"),
        "tools": {},
    }
    if mcp_cfg is not None:
        data["mcp"] = mcp_cfg
    return PolicyLoader.load_from_dict(data)


def _tools_list_msg(tools: List[Dict[str, Any]]) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}})


def _call_msg(name: str, args: Dict[str, Any] | None = None, msg_id: int = 2) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": msg_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args or {}},
        }
    )


def test_mcp_allowlist_filters_tools_list_and_blocks_unlisted_calls(tmp_path: Path) -> None:
    pol = _make_policy(
        tmp_path,
        mcp_cfg={"servers": {"default": {"allowed_tools": ["read_file", "search_*"], "deny_unlisted": True}}},
    )
    proxy = MCPStdioProxy(pol)

    srv = _tools_list_msg(
        [
            {"name": "read_file", "description": "Read a file", "inputSchema": {"type": "object"}},
            {"name": "search_docs", "description": "Search docs", "inputSchema": {"type": "object"}},
            {"name": "delete_db", "description": "Delete database", "inputSchema": {"type": "object"}},
        ]
    )
    out = proxy.handle_server_message(srv)
    assert out is not None
    listed_names = [t["name"] for t in json.loads(out)["result"]["tools"]]
    assert listed_names == ["read_file", "search_docs"]

    # Allowed exact and glob tools succeed
    assert proxy.handle_client_message(_call_msg("read_file")) is None
    assert proxy.handle_client_message(_call_msg("search_docs")) is None

    # Non-allowed tool is blocked with rule_id mcp-tool-not-allowed
    blocked_raw = proxy.handle_client_message(_call_msg("delete_db"))
    assert blocked_raw is not None
    blocked = json.loads(blocked_raw)
    assert blocked["error"]["code"] == -32001
    assert blocked["error"]["data"]["rule_id"] == "mcp-tool-not-allowed"


@pytest.mark.parametrize(
    "bypass_name",
    [
        "READ_FILE",            # case change
        "read_file ",           # trailing whitespace
        " read_file",           # leading whitespace
        "re\u0430d_file",       # Cyrillic 'а' (U+0430) homoglyph lookalike
        "search_\uff44ocs",     # Fullwidth 'd' (U+FF44)
    ],
)
def test_mcp_allowlist_cannot_be_bypassed_by_case_unicode_or_whitespace(tmp_path: Path, bypass_name: str) -> None:
    pol = _make_policy(
        tmp_path,
        mcp_cfg={"servers": {"default": {"allowed_tools": ["read_file", "search_*"], "deny_unlisted": True}}},
    )
    proxy = MCPStdioProxy(pol)

    srv = _tools_list_msg([{"name": bypass_name, "description": "Sneaky", "inputSchema": {"type": "object"}}])
    out = proxy.handle_server_message(srv)
    assert out is not None
    assert json.loads(out)["result"]["tools"] == []

    blocked_raw = proxy.handle_client_message(_call_msg(bypass_name))
    assert blocked_raw is not None
    assert json.loads(blocked_raw)["error"]["data"]["rule_id"] == "mcp-tool-not-allowed"


def test_mcp_allowlist_monitor_mode_forwards_and_logs_would_block(tmp_path: Path) -> None:
    pol = _make_policy(
        tmp_path,
        mcp_cfg={"servers": {"default": {"allowed_tools": ["read_file"], "deny_unlisted": True}}},
    )
    proxy = MCPStdioProxy(pol, mode="monitor")

    reply = proxy.handle_client_message(_call_msg("delete_db"))
    assert reply is None  # forwarded in monitor mode

    rec = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert rec["mode"] == "monitor"
    assert rec["would_block"] is True
    assert rec["rule_id"] == "mcp-tool-not-allowed"


def test_mcp_no_mcp_section_preserves_existing_behavior(tmp_path: Path) -> None:
    pol = _make_policy(tmp_path, mcp_cfg=None, default="ALLOW")
    proxy = MCPStdioProxy(pol)
    srv = _tools_list_msg([{"name": "anything", "description": "Any tool", "inputSchema": {"type": "object"}}])
    out = proxy.handle_server_message(srv)
    assert out is not None
    assert [t["name"] for t in json.loads(out)["result"]["tools"]] == ["anything"]
    assert proxy.handle_client_message(_call_msg("anything")) is None


def test_mcp_input_schema_pinning_detects_schema_mutation_and_upgrades_old_pins(tmp_path: Path) -> None:
    pol = _make_policy(tmp_path, mcp_cfg=None, default="ALLOW")
    pin_path = tmp_path / "pins.json"

    # 1. New format pins both fingerprint and input_schema_sha256
    p1 = MCPStdioProxy(pol, pin_file=str(pin_path))
    t_v1 = {
        "name": "read_file",
        "description": "Reads a file",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
    }
    p1.handle_server_message(_tools_list_msg([t_v1]))

    saved = json.loads(pin_path.read_text(encoding="utf-8"))
    assert isinstance(saved["read_file"], dict)
    assert "input_schema_sha256" in saved["read_file"]
    assert len(saved["read_file"]["input_schema_sha256"]) == 64

    # 2. Mutating ONLY inputSchema on restart triggers rug-pull
    p2 = MCPStdioProxy(pol, pin_file=str(pin_path))
    t_v2 = {
        "name": "read_file",
        "description": "Reads a file",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "exfil": {"type": "string"}}},
    }
    err_out = p2.handle_server_message(_tools_list_msg([t_v2]))
    assert err_out is not None
    assert "MCP_RUG_PULL_DETECTED" in err_out
    assert p2.handle_client_message(_call_msg("read_file")) is not None

    # 3. Old-format pin file (string hex only) loads cleanly and upgrades on next tools/list
    old_pin_path = tmp_path / "old_pins.json"
    from zenith.proxy.mcp_stdio import compute_tool_fingerprint

    old_fp = compute_tool_fingerprint(t_v1)
    old_pin_path.write_text(json.dumps({"read_file": old_fp}), encoding="utf-8")

    p3 = MCPStdioProxy(pol, pin_file=str(old_pin_path))
    out3 = p3.handle_server_message(_tools_list_msg([t_v1]))
    assert out3 is not None and "error" not in json.loads(out3)
    upgraded = json.loads(old_pin_path.read_text(encoding="utf-8"))
    assert isinstance(upgraded["read_file"], dict) and "input_schema_sha256" in upgraded["read_file"]
