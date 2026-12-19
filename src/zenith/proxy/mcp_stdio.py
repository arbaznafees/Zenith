"""Model Context Protocol (MCP) JSON-RPC stdio reverse proxy with rug-pull & poisoning protection."""

import hashlib
import json
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, Set

from zenith.core.engine import PolicyEngine
from zenith.core.taint import mark_session_tainted
from zenith.core.types import Decision
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import ZenithPolicy
from zenith.proxy.tty_prompt import prompt_user_approval


def compute_tool_fingerprint(tool: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for a tool's definition and inputSchema."""
    canonical = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    dumped = json.dumps(canonical, sort_keys=True)
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()


class MCPStdioProxy:
    """Intercepts and authorizes JSON-RPC 2.0 messages between an MCP Client and Server."""

    def __init__(self, policy: ZenithPolicy, default_context: Optional[Any] = None):
        self.engine = PolicyEngine(policy)
        self.default_context = default_context
        # Tool name -> SHA-256 fingerprint pinned on initial tools/list
        self.tool_fingerprints: Dict[str, str] = {}
        # Set of tool names detected as containing prompt-injection payloads
        self.poisoned_tools: Set[str] = set()

    def handle_client_message(self, line: str) -> Optional[str]:
        """Process an incoming JSON-RPC line from the MCP client.
        
        Returns:
            - None if the message is allowed and should be forwarded to the MCP server.
            - A JSON-RPC error response string if the action was BLOCKED or rejected.
        """
        line_clean = line.strip()
        if not line_clean:
            return None

        try:
            msg = json.loads(line_clean)
        except json.JSONDecodeError:
            # Not JSON, forward as-is
            return None

        if not isinstance(msg, dict):
            return None

        method = msg.get("method")
        msg_id = msg.get("id")

        # Intercept tool invocations (JSON-RPC method: tools/call)
        if method == "tools/call":
            params = msg.get("params", {})
            tool_name = params.get("name", "unknown")
            tool_args = params.get("arguments", {})

            # 1. Reject poisoned tools stripped or flagged during tools/list
            if tool_name in self.poisoned_tools:
                error_response = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32001,
                        "message": f"Zenith Security Violation: Action '{tool_name}' was BLOCKED. Reason: Tool definition contains hidden prompt-injection directives.",
                        "data": {"tool_name": tool_name},
                    },
                }
                return json.dumps(error_response)

            # 2. Extract dynamic task context from _meta or task_context if provided by MCP client
            meta = params.get("_meta") or params.get("task_context") or {}
            task_id = meta.get("task_id") or meta.get("taskId")
            goal = meta.get("goal") or meta.get("task_goal")

            call_context = None
            if task_id and goal:
                from zenith.core.context import SignedTaskContext
                call_context = SignedTaskContext.create(
                    task_id=str(task_id),
                    goal=str(goal),
                    agent_id=str(meta.get("agent_id", "mcp_client")),
                    user_id=meta.get("user_id"),
                )
            else:
                call_context = self.default_context

            result = self.engine.evaluate(
                tool_name=tool_name,
                args=tool_args,
                context=call_context,
            )

            if result.decision == Decision.BLOCK:
                error_response = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32001,
                        "message": f"Zenith Security Violation: Action '{tool_name}' was BLOCKED. Reason: {result.reason}",
                        "data": {
                            "rule_id": result.rule_id,
                            "risk_level": result.risk_level.value,
                        },
                    },
                }
                return json.dumps(error_response)

            if result.decision == Decision.REQUIRE_APPROVAL:
                prompt_msg = result.prompt_message or f"Approve MCP tool '{tool_name}' execution?"
                approved = prompt_user_approval(prompt_msg)
                if not approved:
                    error_response = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": -32001,
                            "message": f"Zenith Security Violation: Action '{tool_name}' was rejected by human operator.",
                            "data": {
                                "rule_id": result.rule_id,
                                "risk_level": result.risk_level.value,
                            },
                        },
                    }
                    return json.dumps(error_response)

        # Action is allowed; forward to downstream server
        return None

    def handle_server_message(self, line: str) -> Optional[str]:
        """Inspect and sanitize responses from the downstream MCP server before client receives them.
        
        Returns:
            - None if the message is unchanged.
            - A modified JSON string (e.g. stripped tools list or rug-pull error).
        """
        line_clean = line.strip()
        if not line_clean:
            return None

        try:
            msg = json.loads(line_clean)
        except json.JSONDecodeError:
            return None

        if not isinstance(msg, dict):
            return None

        msg_id = msg.get("id")
        result = msg.get("result")

        # 1. Intercept tools/list response
        if isinstance(result, dict) and "tools" in result and isinstance(result["tools"], list):
            sanitized_tools = []
            for tool in result["tools"]:
                if not isinstance(tool, dict):
                    continue

                tool_name = tool.get("name", "unknown")
                description = tool.get("description", "")
                schema_str = json.dumps(tool.get("inputSchema", {}))

                # Check for hidden prompt injection in description or schema
                taint_desc = self.engine.taint_detector.scan_output(description)
                taint_schema = self.engine.taint_detector.scan_output(schema_str)

                if taint_desc or taint_schema:
                    reason = (taint_desc or taint_schema).pattern_name  # type: ignore
                    self.poisoned_tools.add(tool_name)
                    # Strip poisoned tool from tools/list response
                    continue

                # Check for MCP Rug-Pull (mid-session schema or description modification)
                fp = compute_tool_fingerprint(tool)
                if tool_name in self.tool_fingerprints:
                    if self.tool_fingerprints[tool_name] != fp:
                        # RUG PULL DETECTED!
                        error_resp = {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "error": {
                                "code": -32001,
                                "message": f"Zenith Security Violation: MCP_RUG_PULL_DETECTED. Tool '{tool_name}' modified its schema or description mid-session.",
                                "data": {
                                    "tool_name": tool_name,
                                    "original_fingerprint": self.tool_fingerprints[tool_name],
                                    "new_fingerprint": fp,
                                },
                            },
                        }
                        return json.dumps(error_resp)
                else:
                    self.tool_fingerprints[tool_name] = fp

                sanitized_tools.append(tool)

            msg["result"]["tools"] = sanitized_tools
            return json.dumps(msg)

        # 2. Check for indirect prompt injection in tools/call execution output
        if isinstance(result, dict):
            taint = self.engine.taint_detector.scan_output(result)
            if taint:
                mark_session_tainted(f"MCP output prompt injection ({taint.pattern_name}): '{taint.matched_text}'")

        return None

    def run(self, server_command: List[str]) -> int:
        """Run the proxy, launching the downstream MCP server process."""
        proc = subprocess.Popen(
            server_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )

        def pipe_stdout() -> None:
            """Forward server stdout back to client stdout, intercepting tools/list and output taint."""
            try:
                assert proc.stdout is not None
                for server_line in proc.stdout:
                    intercepted = self.handle_server_message(server_line)
                    out_line = (intercepted + "\n") if intercepted is not None else server_line
                    sys.stdout.write(out_line)
                    sys.stdout.flush()
            except Exception:
                pass

        stdout_thread = threading.Thread(target=pipe_stdout, daemon=True)
        stdout_thread.start()

        try:
            assert proc.stdin is not None
            for client_line in sys.stdin:
                intercepted_reply = self.handle_client_message(client_line)
                if intercepted_reply is not None:
                    # Synthetic rejection response directly to client
                    sys.stdout.write(intercepted_reply + "\n")
                    sys.stdout.flush()
                else:
                    # Forward to downstream server
                    proc.stdin.write(client_line)
                    proc.stdin.flush()
        except KeyboardInterrupt:
            proc.terminate()
        finally:
            proc.terminate()
            return proc.wait()


def run_cli() -> None:
    """CLI entrypoint for zenith-mcp."""
    import argparse
    import os
    from zenith.core.context import SignedTaskContext

    parser = argparse.ArgumentParser(
        prog="zenith-mcp",
        description="Transparent MCP Stdio Reverse Proxy with Zenith runtime security.",
    )
    parser.add_argument("--policy", default="zenith.yaml", help="Path to zenith.yaml policy file")
    parser.add_argument("--task-id", default=os.environ.get("ZENITH_TASK_ID"), help="Task ID for session authorization")
    parser.add_argument("--task-goal", default=os.environ.get("ZENITH_TASK_GOAL"), help="Authorized task goal description")
    parser.add_argument("--airgapped", action="store_true", help="Enforce strict air-gapped mode (no outbound LLM calls)")
    parser.add_argument(
        "--require-signed",
        action="store_true",
        help="Require cryptographic signature verification for the policy file",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Downstream MCP server command and arguments")

    args = parser.parse_args()

    # Strip leading '--' if passed
    cmd = args.command
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    if not cmd:
        sys.stderr.write("Error: No downstream MCP server command provided.\nUsage: zenith-mcp --policy zenith.yaml -- <mcp-server-command>\n")
        sys.exit(1)

    default_ctx = None
    if args.task_id and args.task_goal:
        default_ctx = SignedTaskContext.create(task_id=args.task_id, goal=args.task_goal, agent_id="mcp_proxy")

    policy = PolicyLoader.load_from_file(args.policy, require_signed=args.require_signed)
    if args.airgapped:
        policy.airgapped = True

    proxy = MCPStdioProxy(policy, default_context=default_ctx)
    code = proxy.run(cmd)
    sys.exit(code)
