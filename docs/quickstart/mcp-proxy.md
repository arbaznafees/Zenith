# Quickstart: MCP Proxy (`zenith-mcp`)

`zenith-mcp` wraps any stdio MCP server as a transparent JSON-RPC reverse proxy.

```bash
zenith-mcp \
  --policy zenith.yaml \
  --require-signed \
  --pin-file zenith_pins.json \
  -- python my_mcp_server.py
```

## Policy Allow-Lists and Schema Pinning

Add an optional `mcp` block to `zenith.yaml` to filter `tools/list` responses and block unlisted `tools/call` requests (`mcp-tool-not-allowed`):

```yaml
mcp:
  servers:
    default:
      allowed_tools: ["read_file", "search_*"]
      deny_unlisted: true
```

Tool names are checked with case-sensitive `fnmatch`, ASCII, NFKC, and whitespace normalization. When `--pin-file` is set, `zenith-mcp` pins both the tool fingerprint and the canonical `inputSchema` SHA-256 hash on initial `tools/list`, blocking mid-session or cross-restart mutations (`MCP_RUG_PULL_DETECTED`).
