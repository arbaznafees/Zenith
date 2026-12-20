# Remote MCP over Streamable HTTP

*Implemented against the MCP Streamable HTTP transport specification (`2025-03-26` / `2025-11-25` revisions, checked `2026-12-21` at `modelcontextprotocol.io`).*

`zenith-mcp --remote <URL>` sits between a local stdio MCP client (such as Claude Desktop) and a remote MCP server over HTTPS, applying the same `tools/list` poisoning scan, `inputSchema` SHA-256 pinning, allow-list filtering, and `tools/call` policy checks as the stdio proxy.

## Usage

```bash
export MCP_AUTH_TOKEN="tok-..."
zenith-mcp \
  --policy zenith.yaml \
  --require-signed \
  --pin-file zenith_pins.json \
  --remote https://mcp.example.com/mcp \
  --remote-header-env Authorization=MCP_AUTH_TOKEN
```

- Pass either `--remote URL` or `-- <command>`, never both.
- `--remote-header-env NAME=ENVVAR` is repeatable and reads tokens from environment variables so secrets do not appear on the CLI or in logs/audit/pin files.
- Plain `http://` is rejected unless `--allow-insecure-localhost` is passed for `localhost`, `127.0.0.1`, or `::1`.
- Redirects (`3xx`) and embedded URL credentials (`user:pass@`) are refused.
- Pins for remote servers are stored under `__scopes__["remote:<scheme>://<host><path>"]` in `--pin-file` so they do not collide with stdio or other remote servers.

## Claude Desktop Example (untested with live Claude Desktop GUI)

> Note: The JSON snippet below uses `zenith-mcp --help`-verified flags and has not been tested inside the live Claude Desktop application or against a live external remote MCP server.

```json
{
  "mcpServers": {
    "remote-docs": {
      "command": "zenith-mcp",
      "args": [
        "--policy", "/path/to/zenith.yaml",
        "--require-signed",
        "--pin-file", "/path/to/zenith_pins.json",
        "--remote", "https://mcp.example.com/mcp",
        "--remote-header-env", "Authorization=MCP_AUTH_TOKEN"
      ],
      "env": {
        "MCP_AUTH_TOKEN": "Bearer your-token-here"
      }
    }
  }
}
```

## Not Supported

- **Deprecated HTTP+SSE transport (2024-11-05):** Only Streamable HTTP (`POST` returning `application/json` or `text/event-stream`, optional `Mcp-Session-Id` and `DELETE` on shutdown) is supported.
- **Zenith as an HTTP MCP server:** `zenith-mcp` exposes stdio to the local client; it does not listen on a network port for MCP clients.
- **OAuth flows:** Dynamic OAuth client registration and token refresh flows are not implemented; supply pre-obtained tokens via `--remote-header-env`.
