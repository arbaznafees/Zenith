# Zenith

Zenith is a local-first runtime security toolkit, privacy gateway, and task-bound authorization layer for AI agents.

It runs inside your process or VPC across three planes:

1. **Data Protection Plane (`zenith.privacy`, `zenith.gateway`):** Detects and tokenises, masks, redacts, or blocks PII and API secrets before prompts or tool outputs reach external LLM providers.
2. **Action Firewall (`PolicyEngine`, `@zenith_protect`, `zenith-mcp`):** Evaluates Python, LangChain, and MCP tool calls against deterministic AST rules, built-in threat shields, session taint tracking, and velocity circuit breakers.
3. **Governance and Audit (`zenith sign`, `zenith audit-verify`, `zenith report`):** Verifies Ed25519/HMAC policy signatures, writes hash-chained JSONL audit logs with `.head` truncation checkpoints, and generates static HTML reports.

## 3-Command Quickstart

```bash
pip install zenith-ai
zenith init
zenith benchmark
```

See [Install](install.md) for optional extras and Docker usage.

## Links

- [GitHub Repository](https://github.com/arbaznafees/Zenith)
- [PyPI Package (`zenith-ai`)](https://pypi.org/project/zenith-ai/)
- [Changelog](https://github.com/arbaznafees/Zenith/blob/main/CHANGELOG.md)
- [Security Policy](https://github.com/arbaznafees/Zenith/blob/main/SECURITY.md)
