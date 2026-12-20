# Use Zenith with Claude Desktop

Wrap any stdio MCP server in `claude_desktop_config.json` with `zenith-mcp` so Zenith inspects `tools/list`, pins tool schemas, and gates `tools/call` requests.

## Config File Locations

- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`

## Example Configuration (untested with live Claude Desktop GUI)

> Note: The JSON structure below matches Claude Desktop's `mcpServers` format and uses `zenith-mcp --help`-verified flags, but has not been tested inside the Claude Desktop desktop application on this host.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "zenith-mcp",
      "args": [
        "--policy", "/path/to/zenith.yaml",
        "--require-signed",
        "--pin-file", "/path/to/zenith_pins.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"
      ]
    }
  }
}
```

A copy of this configuration is also provided in `examples/mcp_claude_desktop.json`.
