"""Remote MCP Streamable HTTP client transport (MCP spec 2025-03-26 / 2025-11-25).

Security properties enforced:
- HTTPS only; plain HTTP is permitted only for localhost/127.0.0.1/::1 with `--allow-insecure-localhost`.
- TLS certificate verification is always enabled (`ssl.create_default_context()`).
- HTTP redirects (3xx) are never followed and fail closed, naming only the target URL.
- Embedded URL credentials (`user:pass@`) are rejected.
- Bounded connect/read timeout, max response size, and max SSE event size.
- Header secret values are never logged, written to audit logs, or persisted to pin files.
"""

from __future__ import annotations

import http.client
import json
import ssl
import sys
import urllib.parse
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, TextIO

LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class RemoteMCPError(Exception):
    """Raised when remote MCP transport validation, size limits, or HTTP fails."""


def validate_remote_url(url: str, *, allow_insecure_localhost: bool = False) -> urllib.parse.SplitResult:
    """Validate remote MCP URL scheme, host, and absence of embedded credentials."""
    raw = url.strip()
    if not raw:
        raise RemoteMCPError("Remote MCP URL cannot be empty.")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.username is not None or parsed.password is not None:
        raise RemoteMCPError("Remote MCP URL must not contain embedded credentials (user:pass@).")
    host = (parsed.hostname or "").lower()
    if not host:
        raise RemoteMCPError(f"Remote MCP URL is missing a hostname: {raw}")
    if parsed.scheme == "https":
        return parsed
    if parsed.scheme == "http":
        if allow_insecure_localhost and host in LOCALHOST_HOSTS:
            return parsed
        if host in LOCALHOST_HOSTS:
            raise RemoteMCPError(
                "Plain http:// to localhost requires --allow-insecure-localhost."
            )
        raise RemoteMCPError(f"Remote MCP requires https:// (got http:// for non-localhost host '{host}').")
    raise RemoteMCPError(f"Unsupported remote MCP URL scheme '{parsed.scheme}'; expected https.")


def parse_header_env_specs(specs: Sequence[str]) -> Dict[str, str]:
    """Resolve repeatable `NAME=ENVVAR` header specs from environment variables."""
    headers: Dict[str, str] = {}
    for spec in specs:
        if "=" not in spec:
            raise RemoteMCPError(f"Invalid --remote-header-env '{spec}'; expected NAME=ENVVAR.")
        name, env_var = spec.split("=", 1)
        name = name.strip()
        env_var = env_var.strip()
        if not name or not env_var:
            raise RemoteMCPError(f"Invalid --remote-header-env '{spec}'; empty header name or env var.")
        import os

        val = os.environ.get(env_var)
        if val is None or not val:
            raise RemoteMCPError(f"Environment variable '{env_var}' for header '{name}' is not set or empty.")
        headers[name] = val
    return headers


def iter_sse_events(
    chunks: Iterable[bytes],
    *,
    max_event_bytes: int = 1_048_576,
    max_total_bytes: int = 10_485_760,
) -> Iterator[Dict[str, str]]:
    """Parse SSE byte chunks into event dicts with strict event and total size bounds."""
    buf = b""
    total_bytes = 0
    data_lines: List[str] = []
    event_type = "message"
    event_id = ""
    current_event_bytes = 0

    def _flush() -> Optional[Dict[str, str]]:
        nonlocal data_lines, event_type, event_id, current_event_bytes
        if not data_lines:
            event_type = "message"
            event_id = ""
            current_event_bytes = 0
            return None
        ev = {"event": event_type, "id": event_id, "data": "\n".join(data_lines)}
        data_lines = []
        event_type = "message"
        event_id = ""
        current_event_bytes = 0
        return ev

    for chunk in chunks:
        total_bytes += len(chunk)
        if total_bytes > max_total_bytes:
            raise RemoteMCPError(f"SSE stream exceeded max_response_bytes ({max_total_bytes}).")
        buf += chunk
        while b"\n" in buf:
            raw_line, buf = buf.split(b"\n", 1)
            line = raw_line.rstrip(b"\r").decode("utf-8", errors="replace")
            if line == "":
                ev = _flush()
                if ev is not None:
                    yield ev
                continue
            if line.startswith(":"):
                continue
            current_event_bytes += len(line.encode("utf-8"))
            if current_event_bytes > max_event_bytes:
                raise RemoteMCPError(f"SSE event exceeded max_sse_event_bytes ({max_event_bytes}).")
            if ":" in line:
                field, val = line.split(":", 1)
                if val.startswith(" "):
                    val = val[1:]
            else:
                field, val = line, ""
            if field == "data":
                data_lines.append(val)
            elif field == "event":
                event_type = val
            elif field == "id":
                event_id = val

    if buf.strip():
        line = buf.rstrip(b"\r").decode("utf-8", errors="replace")
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    ev = _flush()
    if ev is not None:
        yield ev


class RemoteMCPTransport:
    """Streamable HTTP client transport for a single remote MCP endpoint."""

    def __init__(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        allow_insecure_localhost: bool = False,
        timeout: float = 30.0,
        max_response_bytes: int = 10_485_760,
        max_sse_event_bytes: int = 1_048_576,
    ) -> None:
        self.parsed = validate_remote_url(url, allow_insecure_localhost=allow_insecure_localhost)
        self.url = url.strip()
        self._headers = dict(headers or {})
        self.timeout = float(timeout)
        self.max_response_bytes = int(max_response_bytes)
        self.max_sse_event_bytes = int(max_sse_event_bytes)
        self.session_id: Optional[str] = None
        self._ssl_ctx = ssl.create_default_context() if self.parsed.scheme == "https" else None

    @property
    def pin_scope(self) -> str:
        """Stable server scope key for pin files without query strings or credentials."""
        return f"remote:{self.parsed.scheme}://{self.parsed.netloc}{self.parsed.path}"

    def _connect(self) -> http.client.HTTPConnection:
        host = self.parsed.hostname or ""
        port = self.parsed.port
        if self.parsed.scheme == "https":
            return http.client.HTTPSConnection(host, port=port, timeout=self.timeout, context=self._ssl_ctx)
        return http.client.HTTPConnection(host, port=port, timeout=self.timeout)

    def _request_target(self) -> str:
        path = self.parsed.path or "/"
        if self.parsed.query:
            return f"{path}?{self.parsed.query}"
        return path

    def send_message(self, raw_json_line: str) -> List[str]:
        """POST a JSON-RPC payload and return server JSON-RPC response strings."""
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self._headers,
        }
        if self.session_id:
            req_headers["Mcp-Session-Id"] = self.session_id

        conn = self._connect()
        try:
            conn.request("POST", self._request_target(), body=raw_json_line.encode("utf-8"), headers=req_headers)
            resp = conn.getresponse()

            if resp.status in (301, 302, 303, 307, 308):
                target = resp.getheader("Location") or "<unknown>"
                raise RemoteMCPError(f"HTTP redirect refused (status {resp.status} -> {target}).")

            sid = resp.getheader("Mcp-Session-Id")
            if sid:
                self.session_id = sid

            if resp.status == 202:
                return []

            if resp.status >= 400:
                raise RemoteMCPError(f"Remote MCP server returned HTTP {resp.status}.")

            ct = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ct == "application/json":
                body = resp.read(self.max_response_bytes + 1)
                if len(body) > self.max_response_bytes:
                    raise RemoteMCPError(f"Response body exceeded max_response_bytes ({self.max_response_bytes}).")
                text = body.decode("utf-8", errors="replace").strip()
                try:
                    json.loads(text)
                except json.JSONDecodeError as exc:
                    raise RemoteMCPError(f"Remote server returned malformed JSON: {exc}") from exc
                return [text]

            if ct == "text/event-stream":
                def _chunks() -> Iterator[bytes]:
                    while True:
                        chunk = resp.read(4096)
                        if not chunk:
                            break
                        yield chunk

                out: List[str] = []
                for ev in iter_sse_events(
                    _chunks(),
                    max_event_bytes=self.max_sse_event_bytes,
                    max_total_bytes=self.max_response_bytes,
                ):
                    data_str = ev.get("data", "").strip()
                    if data_str:
                        out.append(data_str)
                return out

            raise RemoteMCPError(f"Unexpected Content-Type '{ct}' from remote MCP server.")
        except RemoteMCPError:
            raise
        except Exception as exc:
            raise RemoteMCPError(f"Remote MCP connection error: {exc.__class__.__name__}: {exc}") from exc
        finally:
            conn.close()

    def close(self) -> None:
        """Send best-effort HTTP DELETE to terminate an active Mcp-Session-Id."""
        if not self.session_id:
            return
        headers = {"Mcp-Session-Id": self.session_id, **self._headers}
        conn = self._connect()
        try:
            conn.request("DELETE", self._request_target(), headers=headers)
            conn.getresponse().read(1024)
        except Exception:
            pass
        finally:
            conn.close()


def run_remote_proxy(
    proxy: Any,
    transport: RemoteMCPTransport,
    *,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
) -> int:
    """Relay stdio JSON-RPC messages through `proxy` to a remote Streamable HTTP server."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout

    try:
        for client_line in in_stream:
            stripped = client_line.strip()
            if not stripped:
                continue

            intercepted_reply = proxy.handle_client_message(client_line)
            if intercepted_reply is not None:
                out_stream.write(intercepted_reply + "\n")
                out_stream.flush()
                continue

            msg_id = None
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    msg_id = parsed.get("id")
            except Exception:
                pass

            try:
                responses = transport.send_message(stripped)
            except RemoteMCPError as exc:
                if msg_id is not None:
                    err_obj = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32000, "message": str(exc)},
                    }
                    out_stream.write(json.dumps(err_obj) + "\n")
                    out_stream.flush()
                continue

            for srv_line in responses:
                intercepted = proxy.handle_server_message(srv_line)
                out_line = intercepted if intercepted is not None else srv_line
                out_stream.write(out_line.rstrip("\r\n") + "\n")
                out_stream.flush()
    finally:
        transport.close()
        proxy.engine.audit_logger.close()

    return 0
