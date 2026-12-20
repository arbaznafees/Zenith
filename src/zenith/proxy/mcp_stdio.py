"""Model Context Protocol (MCP) JSON-RPC stdio reverse proxy with rug-pull & poisoning protection.

Security properties enforced:
- Fail-closed parsing: malformed JSON, non-object/non-array payloads, non-object params, and
  non-string tool names produce JSON-RPC errors (-32700 / -32600 / -32602) and are never forwarded.
- Batch array inspection: every element of a JSON-RPC batch is evaluated; if any element is
  blocked or invalid, the entire batch is rejected with per-element errors.
- Thread-safe TaintState shared between the server-output reader thread and client-request loop.
- Client-supplied `_meta` / `task_context` is recorded as untrusted and never used for authorization.
- Persisted TOFU tool pins (`--pin-file`) detect mid-session and cross-restart rug-pulls.
- Synchronized stdout writes and clean child process termination on stdin EOF.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import subprocess
import sys
import threading
import unicodedata
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from zenith.core.engine import PolicyEngine
from zenith.core.taint import TaintState
from zenith.core.types import Decision, RiskLevel
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import ZenithPolicy
from zenith.proxy.tty_prompt import resolve_approval


def compute_tool_fingerprint(tool: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for a tool's full MCP definition."""
    canonical = {
        "name": tool.get("name", ""),
        "title": tool.get("title", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "outputSchema": tool.get("outputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    dumped = json.dumps(canonical, sort_keys=True)
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()


def compute_input_schema_fingerprint(tool: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest of a tool's canonical-JSON inputSchema."""
    schema = tool.get("inputSchema", {})
    dumped = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()


def _jsonrpc_error(msg_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


_MONITOR_BANNER_LOCK = threading.Lock()
_MONITOR_BANNER_PRINTED = False


def _emit_monitor_banner_once() -> None:
    global _MONITOR_BANNER_PRINTED
    with _MONITOR_BANNER_LOCK:
        if not _MONITOR_BANNER_PRINTED:
            sys.stderr.write("MONITOR MODE: violations are logged, NOT blocked\n")
            sys.stderr.flush()
            _MONITOR_BANNER_PRINTED = True


class MCPStdioProxy:
    """Intercepts and authorizes JSON-RPC 2.0 messages between an MCP Client and Server."""

    def __init__(
        self,
        policy: ZenithPolicy,
        default_context: Optional[Any] = None,
        pin_file: Optional[str] = None,
        allow_tools: Optional[Iterable[str]] = None,
        deny_tools: Optional[Iterable[str]] = None,
        mode: Optional[str] = None,
        server_name: str = "default",
    ):
        self.engine = PolicyEngine(policy, mode=mode)
        if self.engine.mode == "monitor":
            _emit_monitor_banner_once()
        self.default_context = default_context
        self.pin_file: Optional[Path] = Path(pin_file) if pin_file else None
        self.allow_tools: Optional[Set[str]] = set(allow_tools) if allow_tools is not None else None
        self.deny_tools: Set[str] = set(deny_tools) if deny_tools is not None else set()
        self.server_name = server_name
        mcp_servers = policy.mcp.servers if getattr(policy, "mcp", None) is not None and policy.mcp else {}
        self._mcp_server_cfg = mcp_servers.get(server_name) or mcp_servers.get("default")

        self.taint_state = TaintState()
        self._stdout_lock = threading.Lock()
        self._state_lock = threading.Lock()

        # Tool name -> SHA-256 fingerprint pinned on initial tools/list (optionally persisted)
        self.tool_fingerprints: Dict[str, str] = {}
        # Tool name -> SHA-256 of canonical inputSchema
        self.tool_schema_pins: Dict[str, str] = {}
        # Set of tool names detected as containing prompt-injection payloads
        self.poisoned_tools: Set[str] = set()
        # Set of tool names that failed rug-pull verification this session
        self.mutated_tools: Set[str] = set()

        if self.pin_file is not None and self.pin_file.exists():
            try:
                loaded = json.loads(self.pin_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    scope_data: Any
                    if self.server_name == "default":
                        scope_data = {k: v for k, v in loaded.items() if k != "__scopes__"}
                    else:
                        scopes = loaded.get("__scopes__", {})
                        scope_data = scopes.get(self.server_name, {}) if isinstance(scopes, dict) else {}
                    if isinstance(scope_data, dict):
                        for k, v in scope_data.items():
                            name_str = str(k)
                            if isinstance(v, str):
                                # Backward-compatible load of old string-only pin format
                                self.tool_fingerprints[name_str] = v
                            elif isinstance(v, dict):
                                if "fingerprint" in v:
                                    self.tool_fingerprints[name_str] = str(v["fingerprint"])
                                if "input_schema_sha256" in v and v["input_schema_sha256"]:
                                    self.tool_schema_pins[name_str] = str(v["input_schema_sha256"])
            except Exception as e:
                sys.stderr.write(f"[zenith-mcp] Warning: failed to load pin file {self.pin_file}: {e}\n")

    def _is_tool_allowed_by_policy(self, tool_name: str) -> bool:
        """Check policy.mcp.servers[server_name].allowed_tools with strict name normalization."""
        cfg = self._mcp_server_cfg
        if cfg is None or cfg.allowed_tools is None:
            return True
        if tool_name != tool_name.strip() or not tool_name.isascii():
            return False
        if unicodedata.normalize("NFKC", tool_name) != tool_name:
            return False
        for pattern in cfg.allowed_tools:
            if fnmatch.fnmatchcase(tool_name, pattern):
                return True
        return not cfg.deny_unlisted

    def _save_pins(self) -> None:
        if self.pin_file is None:
            return
        try:
            self.pin_file.parent.mkdir(parents=True, exist_ok=True)
            existing: Dict[str, Any] = {}
            if self.pin_file.exists():
                try:
                    raw = json.loads(self.pin_file.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        existing = raw
                except Exception:
                    existing = {}

            scoped_entries: Dict[str, Dict[str, str]] = {}
            for name, fp in self.tool_fingerprints.items():
                entry: Dict[str, str] = {"fingerprint": fp}
                if name in self.tool_schema_pins:
                    entry["input_schema_sha256"] = self.tool_schema_pins[name]
                scoped_entries[name] = entry

            if self.server_name == "default":
                payload: Dict[str, Any] = dict(scoped_entries)
                if isinstance(existing.get("__scopes__"), dict):
                    payload["__scopes__"] = existing["__scopes__"]
            else:
                payload = dict(existing)
                scopes = payload.get("__scopes__")
                if not isinstance(scopes, dict):
                    scopes = {}
                scopes[self.server_name] = scoped_entries
                payload["__scopes__"] = scopes

            tmp = Path(str(self.pin_file) + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.pin_file)
        except Exception as e:
            sys.stderr.write(f"[zenith-mcp] Warning: failed to persist pin file {self.pin_file}: {e}\n")

    def _evaluate_client_item(self, msg: Any) -> Optional[Dict[str, Any]]:
        """Evaluate a single JSON-RPC request object. Returns None if allowed, or an error dict."""
        if not isinstance(msg, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request: JSON-RPC message must be an object.")

        msg_id = msg.get("id")
        method = msg.get("method")

        if method != "tools/call":
            return None

        params = msg.get("params")
        if not isinstance(params, dict):
            return _jsonrpc_error(msg_id, -32602, "Invalid params: 'params' must be a JSON object.")

        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(msg_id, -32602, "Invalid params: 'name' must be a non-empty string.")

        tool_args = params.get("arguments", {})
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_args, dict):
            return _jsonrpc_error(msg_id, -32602, "Invalid params: 'arguments' must be a JSON object.")

        with self._state_lock:
            if tool_name in self.poisoned_tools:
                return _jsonrpc_error(
                    msg_id,
                    -32001,
                    f"Zenith Security Violation: Action '{tool_name}' was BLOCKED. "
                    "Reason: Tool definition contains hidden prompt-injection directives.",
                    {"tool_name": tool_name},
                )
            if tool_name in self.mutated_tools:
                return _jsonrpc_error(
                    msg_id,
                    -32001,
                    f"Zenith Security Violation: Action '{tool_name}' was BLOCKED due to prior rug-pull mutation.",
                    {"tool_name": tool_name},
                )

        if tool_name in self.deny_tools:
            return _jsonrpc_error(
                msg_id,
                -32001,
                f"Zenith Security Violation: Action '{tool_name}' is denied by --deny-tools.",
                {"tool_name": tool_name},
            )
        if self.allow_tools is not None and tool_name not in self.allow_tools:
            return _jsonrpc_error(
                msg_id,
                -32001,
                f"Zenith Security Violation: Action '{tool_name}' is not in --allow-tools.",
                {"tool_name": tool_name},
            )
        if not self._is_tool_allowed_by_policy(tool_name):
            reason = f"MCP tool '{tool_name}' is not allowed by policy mcp.servers.{self.server_name}.allowed_tools."
            if self.engine.mode == "monitor":
                self.engine.audit_logger.log(
                    decision=Decision.ALLOW,
                    tool_name=tool_name,
                    args=tool_args,
                    reason=reason,
                    risk_level=RiskLevel.HIGH,
                    latency_us=0.0,
                    rule_id="mcp-tool-not-allowed",
                    policy_id=self.engine.policy.policy_id,
                    policy_sha256=self.engine.policy.policy_sha256,
                    mode="monitor",
                    would_block=True,
                    would_have="BLOCK",
                )
                return None
            self.engine.audit_logger.log(
                decision=Decision.BLOCK,
                tool_name=tool_name,
                args=tool_args,
                reason=reason,
                risk_level=RiskLevel.HIGH,
                latency_us=0.0,
                rule_id="mcp-tool-not-allowed",
                policy_id=self.engine.policy.policy_id,
                policy_sha256=self.engine.policy.policy_sha256,
                mode="enforce",
                would_block=False,
            )
            return _jsonrpc_error(
                msg_id,
                -32001,
                f"Zenith Security Violation: {reason}",
                {"tool_name": tool_name, "rule_id": "mcp-tool-not-allowed"},
            )

        # Untrusted client _meta is logged for visibility only, NEVER used for authorization
        extra_meta: Optional[Dict[str, Any]] = None
        untrusted_meta = params.get("_meta") or params.get("task_context")
        if untrusted_meta is not None:
            extra_meta = {"untrusted_client_meta": {"source": "client_untrusted", "payload": untrusted_meta}}

        result = self.engine.evaluate(
            tool_name=tool_name,
            args=tool_args,
            context=self.default_context,
            taint_state=self.taint_state,
            extra_metadata=extra_meta,
        )

        if result.decision == Decision.BLOCK:
            return _jsonrpc_error(
                msg_id,
                -32001,
                f"Zenith Security Violation: Action '{tool_name}' was BLOCKED. Reason: {result.reason}",
                {"rule_id": result.rule_id, "risk_level": result.risk_level.value},
            )

        if result.decision == Decision.REQUIRE_APPROVAL:
            prompt_msg = result.prompt_message or f"Approve MCP tool '{tool_name}' execution?"
            timeout_s = int(result.metadata.get("timeout_seconds", 60))
            fallback = Decision(result.metadata.get("fallback", Decision.BLOCK.value))
            approver = None
            if getattr(self.engine.policy, "approval", None) is not None and self.engine.policy.approval is not None:
                if self.engine.policy.approval.mode == "queue":
                    from zenith.proxy.approval_queue import QueueApprover

                    approver = QueueApprover(
                        directory=self.engine.policy.approval.directory,
                        timeout_seconds=self.engine.policy.approval.timeout_seconds,
                        notify_webhook=self.engine.policy.approval.notify_webhook,
                    )
                    timeout_s = self.engine.policy.approval.timeout_seconds
            approved, outcome, approval_latency = resolve_approval(
                prompt_msg,
                timeout_seconds=timeout_s,
                fallback=fallback,
                tool_name=tool_name,
                rule_id=result.rule_id,
                args=tool_args,
                approver=approver,
            )
            self.engine.finalize(
                result, approved=approved if outcome != "timed_out" else (True if approved else None)
            )
            self.engine.audit_logger.log_approval_outcome(
                tool_name=tool_name,
                outcome=outcome,
                decision=Decision.ALLOW if approved else Decision.BLOCK,
                latency_us=approval_latency,
                rule_id=result.rule_id,
                task_id=self.default_context.task_id if self.default_context else None,
                agent_id=self.default_context.agent_id if self.default_context else None,
                policy_id=self.engine.policy.policy_id,
                policy_sha256=self.engine.policy.policy_sha256,
            )
            if not approved:
                return _jsonrpc_error(
                    msg_id,
                    -32001,
                    f"Zenith Security Violation: Action '{tool_name}' was rejected by human operator.",
                    {"rule_id": result.rule_id, "risk_level": result.risk_level.value},
                )

        return None

    def handle_client_message(self, line: str) -> Optional[str]:
        """Process an incoming JSON-RPC line from the MCP client.

        Returns:
            - None if the message is allowed and should be forwarded to the MCP server.
            - A JSON-RPC error response string (or batch error array) if blocked or malformed.
        """
        line_clean = line.strip()
        if not line_clean:
            return None

        try:
            msg = json.loads(line_clean)
        except json.JSONDecodeError as e:
            return json.dumps(_jsonrpc_error(None, -32700, f"Parse error: invalid JSON ({e})"))

        try:
            if isinstance(msg, list):
                if not msg:
                    return json.dumps(_jsonrpc_error(None, -32600, "Invalid Request: empty JSON-RPC batch."))
                errors: List[Optional[Dict[str, Any]]] = [self._evaluate_client_item(item) for item in msg]
                if any(err is not None for err in errors):
                    batch_errors = [
                        err
                        if err is not None
                        else _jsonrpc_error(
                            item.get("id") if isinstance(item, dict) else None,
                            -32001,
                            "Zenith Security Violation: Batch rejected because another call in the batch failed.",
                        )
                        for item, err in zip(msg, errors)
                    ]
                    return json.dumps(batch_errors)
                return None

            if not isinstance(msg, dict):
                return json.dumps(
                    _jsonrpc_error(None, -32600, "Invalid Request: JSON-RPC payload must be an object or array.")
                )

            err = self._evaluate_client_item(msg)
            return json.dumps(err) if err is not None else None
        except Exception as e:
            sys.stderr.write(f"[zenith-mcp] Internal error evaluating client message: {e}\n")
            msg_id = msg.get("id") if isinstance(msg, dict) else None
            return json.dumps(_jsonrpc_error(msg_id, -32603, f"Internal proxy error: {e}"))

    def handle_server_message(self, line: str) -> Optional[str]:
        """Inspect and sanitize responses/requests from the downstream MCP server.

        Returns:
            - None if the message is unchanged.
            - A modified JSON string (e.g. stripped tools list or rug-pull/security error).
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
        method = msg.get("method")
        result = msg.get("result")

        # 1. Gate untrusted server-initiated requests (sampling / elicitation)
        if isinstance(method, str) and (method.startswith("sampling/") or method.startswith("elicitation/")):
            self.taint_state.mark(f"Untrusted server-initiated request: {method}")
            self.engine.audit_logger.log(
                decision=Decision.BLOCK,
                tool_name=method,
                args={},
                reason=f"Blocked untrusted server-initiated MCP request '{method}'.",
                risk_level=RiskLevel.HIGH,
                latency_us=0.0,
                rule_id="mcp-server-request-gate",
                policy_id=self.engine.policy.policy_id,
                policy_sha256=self.engine.policy.policy_sha256,
            )
            return json.dumps(
                _jsonrpc_error(
                    msg_id,
                    -32001,
                    f"Zenith Security Violation: Server-initiated '{method}' request blocked.",
                )
            )

        # 2. Intercept tools/list response (poisoning scan + persisted TOFU rug-pull pins)
        if isinstance(result, dict) and "tools" in result and isinstance(result["tools"], list):
            sanitized_tools: List[Dict[str, Any]] = []
            pins_updated = False
            for tool in result["tools"]:
                if not isinstance(tool, dict):
                    continue

                tool_name = str(tool.get("name", "unknown"))

                if not self._is_tool_allowed_by_policy(tool_name):
                    continue

                # Scan entire tool definition (description, title, schemas, annotations, nested descriptions)
                taint_hit = self.engine.taint_detector.scan_output(tool)
                if taint_hit:
                    with self._state_lock:
                        self.poisoned_tools.add(tool_name)
                    continue

                fp = compute_tool_fingerprint(tool)
                schema_fp = compute_input_schema_fingerprint(tool)
                with self._state_lock:
                    if tool_name in self.tool_fingerprints:
                        schema_mismatch = (
                            tool_name in self.tool_schema_pins and self.tool_schema_pins[tool_name] != schema_fp
                        )
                        if self.tool_fingerprints[tool_name] != fp or schema_mismatch:
                            self.mutated_tools.add(tool_name)
                            self.engine.audit_logger.log(
                                decision=Decision.BLOCK,
                                tool_name=tool_name,
                                args={},
                                reason=f"MCP_RUG_PULL_DETECTED for '{tool_name}'.",
                                risk_level=RiskLevel.CRITICAL,
                                latency_us=0.0,
                                rule_id="mcp-rug-pull-detected",
                                policy_id=self.engine.policy.policy_id,
                                policy_sha256=self.engine.policy.policy_sha256,
                            )
                            return json.dumps(
                                _jsonrpc_error(
                                    msg_id,
                                    -32001,
                                    f"Zenith Security Violation: MCP_RUG_PULL_DETECTED. "
                                    f"Tool '{tool_name}' modified its schema or description.",
                                    {
                                        "tool_name": tool_name,
                                        "original_fingerprint": self.tool_fingerprints[tool_name],
                                        "new_fingerprint": fp,
                                    },
                                )
                            )
                        if tool_name not in self.tool_schema_pins:
                            self.tool_schema_pins[tool_name] = schema_fp
                            pins_updated = True
                    else:
                        self.tool_fingerprints[tool_name] = fp
                        self.tool_schema_pins[tool_name] = schema_fp
                        pins_updated = True
                        if self.pin_file is not None:
                            sys.stderr.write(
                                f"[zenith-mcp] TOFU warning: pinned new tool '{tool_name}' ({fp[:12]}...)\n"
                            )

                sanitized_tools.append(tool)

            if pins_updated:
                with self._state_lock:
                    self._save_pins()

            msg["result"]["tools"] = sanitized_tools
            return json.dumps(msg)

        # 3. Scan the entire server message (result, error, notifications, resources/read, prompts/get)
        taint = self.engine.taint_detector.scan_output(msg)
        if taint:
            self.taint_state.mark(f"MCP server message prompt injection ({taint.pattern_name}): [MASKED]")

        return None

    def _write_stdout(self, text: str) -> None:
        with self._stdout_lock:
            sys.stdout.write(text)
            sys.stdout.flush()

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
                    try:
                        intercepted = self.handle_server_message(server_line)
                        out_line = (intercepted + "\n") if intercepted is not None else server_line
                        self._write_stdout(out_line)
                    except Exception as e:
                        sys.stderr.write(f"[zenith-mcp] Error handling server message: {e}\n")
            except Exception as e:
                sys.stderr.write(f"[zenith-mcp] Server stdout reader error: {e}\n")

        stdout_thread = threading.Thread(target=pipe_stdout, daemon=True)
        stdout_thread.start()

        exit_code = 0
        try:
            assert proc.stdin is not None
            for client_line in sys.stdin:
                intercepted_reply = self.handle_client_message(client_line)
                if intercepted_reply is not None:
                    self._write_stdout(intercepted_reply + "\n")
                else:
                    proc.stdin.write(client_line)
                    proc.stdin.flush()
        except KeyboardInterrupt:
            pass
        finally:
            if proc.stdin is not None and not proc.stdin.closed:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
            try:
                exit_code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    exit_code = proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    exit_code = proc.wait()
            stdout_thread.join(timeout=2)
            self.engine.audit_logger.close()

        return exit_code


def run_cli() -> None:
    """CLI entrypoint for zenith-mcp."""
    import argparse

    from zenith.core.context import SignedTaskContext

    parser = argparse.ArgumentParser(
        prog="zenith-mcp",
        description="Transparent MCP Stdio Reverse Proxy with Zenith runtime security.",
    )
    parser.add_argument("--policy", default="zenith.yaml", help="Path to zenith.yaml policy file")
    parser.add_argument("--task-id", default=os.environ.get("ZENITH_TASK_ID"), help="Task ID for session authorization")
    parser.add_argument(
        "--task-goal",
        default=os.environ.get("ZENITH_TASK_GOAL"),
        help="Authorized task goal description",
    )
    parser.add_argument(
        "--airgapped",
        action="store_true",
        help="Enforce strict air-gapped mode (no outbound LLM calls)",
    )
    parser.add_argument(
        "--require-signed",
        action="store_true",
        help="Require cryptographic signature verification for the policy file",
    )
    parser.add_argument("--pin-file", default=None, help="Path to JSON file for persisted tool fingerprint pins")
    parser.add_argument("--allow-tools", default=None, help="Comma-separated allow-list of permitted MCP tool names")
    parser.add_argument("--deny-tools", default=None, help="Comma-separated deny-list of blocked MCP tool names")
    parser.add_argument(
        "--mode",
        default=None,
        choices=["enforce", "monitor"],
        help="Evaluation mode (enforce or monitor). Defaults to ZENITH_MODE/policy.mode/enforce.",
    )
    parser.add_argument("--remote", default=None, help="Remote MCP Streamable HTTP endpoint URL (https://...)")
    parser.add_argument(
        "--remote-header-env",
        action="append",
        default=[],
        help="Repeatable NAME=ENVVAR header passed to remote MCP server (never printed to logs)",
    )
    parser.add_argument(
        "--allow-insecure-localhost",
        action="store_true",
        help="Allow plain http:// for localhost/127.0.0.1/::1 remote MCP endpoints",
    )
    parser.add_argument("--remote-timeout", type=float, default=30.0, help="Remote HTTP timeout in seconds")
    parser.add_argument("--remote-max-bytes", type=int, default=10_485_760, help="Max remote HTTP response bytes")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Downstream MCP server command and arguments")

    args = parser.parse_args()

    cmd = args.command
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    if args.remote and cmd:
        sys.stderr.write("Error: Specify either --remote URL or -- <command>, not both.\n")
        sys.exit(1)

    if not args.remote and not cmd:
        sys.stderr.write(
            "Error: No downstream MCP server command or --remote URL provided.\n"
            "Usage: zenith-mcp --policy zenith.yaml -- <mcp-server-command>\n"
            "   or: zenith-mcp --policy zenith.yaml --remote https://example.com/mcp\n"
        )
        sys.exit(1)

    default_ctx = None
    if args.task_id and args.task_goal:
        default_ctx = SignedTaskContext.create(task_id=args.task_id, goal=args.task_goal, agent_id="mcp_proxy")

    policy = PolicyLoader.load_from_file(args.policy, require_signed=args.require_signed)
    if args.airgapped:
        policy.airgapped = True

    allow_set = {t.strip() for t in args.allow_tools.split(",") if t.strip()} if args.allow_tools else None
    deny_set = {t.strip() for t in args.deny_tools.split(",") if t.strip()} if args.deny_tools else None

    if args.remote:
        from zenith.proxy.mcp_remote import (
            RemoteMCPError,
            RemoteMCPTransport,
            parse_header_env_specs,
            run_remote_proxy,
        )

        try:
            headers = parse_header_env_specs(args.remote_header_env)
            transport = RemoteMCPTransport(
                args.remote,
                headers=headers,
                allow_insecure_localhost=args.allow_insecure_localhost,
                timeout=args.remote_timeout,
                max_response_bytes=args.remote_max_bytes,
            )
        except RemoteMCPError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            sys.exit(1)

        proxy = MCPStdioProxy(
            policy,
            default_context=default_ctx,
            pin_file=args.pin_file,
            allow_tools=allow_set,
            deny_tools=deny_set,
            mode=args.mode,
            server_name=transport.pin_scope,
        )
        code = run_remote_proxy(proxy, transport)
        sys.exit(code)

    proxy = MCPStdioProxy(
        policy,
        default_context=default_ctx,
        pin_file=args.pin_file,
        allow_tools=allow_set,
        deny_tools=deny_set,
        mode=args.mode,
    )
    code = proxy.run(cmd)
    sys.exit(code)


if __name__ == "__main__":
    run_cli()
