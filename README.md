<div align="center">

```text
███████╗███████╗███╗   ██╗██╗████████╗██╗  ██╗
╚══███╔╝██╔════╝████╗  ██║██║╚══██╔══╝██║  ██║
  ███╔╝ █████╗  ██╔██╗ ██║██║   ██║   ███████║
 ███╔╝  ██╔══╝  ██║╚██╗██║██║   ██║   ██╔══██║
███████╗███████╗██║ ╚████║██║   ██║   ██║  ██║
╚══════╝╚══════╝╚═╝  ╚═══╝╚═╝   ╚═╝   ╚═╝  ╚═╝
     INSPECT  ·  PROTECT  ·  ENFORCE  ·  AUDIT
```

**Local-first runtime security, privacy gateway, and task-bound authorization for AI agents.**

[![CI](https://github.com/arbaznafees/Zenith/actions/workflows/ci.yml/badge.svg)](https://github.com/arbaznafees/Zenith/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/zenith-ai.svg)](https://pypi.org/project/zenith-ai/)
[![Python versions](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://github.com/arbaznafees/Zenith)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-blue.svg)](https://arbaznafees.github.io/Zenith/)

[Install](#install) · [What it does](#what-it-does) · [Quickstart](#quickstart) · [Measured results](#measured-results) · [Limitations](#limitations)

</div>

## Install

```bash
pip install zenith-ai
```

Optional extras (`pip install "zenith-ai[<extra>]"`): `semantic` (Gemini semantic check), `crypto` (Ed25519 signing and encrypted vault), `gateway` (FastAPI/uvicorn proxy), `privacy` (Presidio NER), `dev`, `docs`, or `all`.

Verify the installation and run the local simulation:

```bash
zenith --version
zenith demo
```

## What it does

- **Data Protection Plane ([Privacy Quickstart](docs/quickstart/privacy.md), [Gateway Quickstart](docs/quickstart/gateway.md)):** Detects and tokenises, masks, redacts, or blocks PII and API secrets before prompts or tool outputs reach external LLM providers.
- **Action Firewall ([Decorator Quickstart](docs/quickstart/decorator.md), [MCP Proxy Quickstart](docs/quickstart/mcp-proxy.md)):** Evaluates Python, LangChain, and MCP tool calls against deterministic AST rules, built-in threat shields, session taint tracking, canary tokens, and velocity circuit breakers.
- **Governance and Audit ([Audit Concepts](docs/concepts/audit.md), [Approvals Guide](docs/guides/approvals.md)):** Verifies Ed25519/HMAC policy signatures, writes hash-chained JSONL audit logs with `.head` checkpoints, exports filtered CSV/JSON/JSONL/CEF reports, and supports TTY or signed file-based human approvals.

## Quickstart

### Python Decorator

```python
from zenith import TaskContext, zenith_protect

@zenith_protect(policy="zenith.yaml", tool_name="execute_sql_query")
def execute_sql_query(query: str) -> str:
    return f"Executed: {query}"

with TaskContext(task_id="T-101", goal="Read catalog", allowed_tools=["execute_sql_query"]):
    print(execute_sql_query(query="SELECT id, name FROM products"))
```

### Privacy Protector

```python
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector

policy = PrivacyPolicy.from_dict({"default_action": "tokenise", "entities": {"EMAIL": "tokenise"}})
protector = Protector(policy, vault=InMemoryVault(), tenant="acme")

protected = protector.protect("Email aarav@example.com about order #42", purpose="support")
print(protected.text)
# Email [EMAIL_1] about order #42

restored = protector.restore(
    protected.text,
    actor="support-agent",
    purpose="support",
    allow=["EMAIL"],
)
print(restored)
# Email aarav@example.com about order #42
```

### MCP Proxy (`zenith-mcp`)

```bash
zenith-mcp \
  --policy zenith.yaml \
  --require-signed \
  --pin-file zenith_pins.json \
  -- python my_mcp_server.py
```

### OpenAI-Compatible Gateway

```bash
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --host 127.0.0.1 --port 8787
```

Docker usage:

```bash
docker compose -f docker-compose.example.yml up
```

Runnable examples: [decorator_basic.py](examples/decorator_basic.py), [privacy_protect.py](examples/privacy_protect.py), [mcp_claude_desktop.json](examples/mcp_claude_desktop.json), and [gateway_openai_sdk.py](examples/gateway_openai_sdk.py).

## Rolling out safely

Use monitor mode to observe how a policy behaves on real traffic before blocking calls (see [Monitor Mode](docs/concepts/monitor-mode.md)):

```bash
zenith init --template finance --dir .
set ZENITH_MODE=monitor          # POSIX: export ZENITH_MODE=monitor
zenith monitor-report zenith_audit.jsonl
set ZENITH_MODE=enforce          # POSIX: export ZENITH_MODE=enforce
```

`PolicyEngine` logs would-be violations with `mode="monitor"` and `would_block=true` while returning `ALLOW`. Privacy `Protector` and `zenith gateway` input protection always enforce so raw PII and secrets are never sent upstream.

## Measured results

Run `zenith benchmark`, `zenith bench-fp`, and `zenith bench-latency` to reproduce locally:

- **Attack Regression Suite:** 20/20 known regression vectors mitigated.
- **Evasion Corpus:** 10/12 adversarial bypass probes caught (2 known bypasses explicitly reported: ROT13 and reversed strings).
- **Benign Corpus False-Positive Rate (`tests/corpus/benign.jsonl`):** 0/160 (`0.00%`) with per-tool `shields.injection.fields` scoping.
- **Latency (`zenith bench-latency`, 1000 iterations):**
  - Audit OFF: p50 `42.2 µs`, p95 `78.2 µs`, p99 `91.6 µs`
  - Audit ON: p50 `1555.2 µs`, p95 `3342.1 µs`, p99 `4513.7 µs`
  - MCP Proxy Check: p50 `23.1 µs`, p95 `46.0 µs`, p99 `66.2 µs`
  - Audit ON is slower because every decision acquires a cross-process file lock, computes a SHA-256 hash-chain/MAC entry, and flushes/fsyncs the JSONL record to disk.
  - Measured on Windows-11-10.0.26300-SP0 / Intel64 Family 6 Model 151 Stepping 2, GenuineIntel / Python 3.12.2; reproduce with `zenith bench-latency`.

## Limitations

- **Compromised Host:** An attacker with code execution or root access in the Zenith process can bypass in-process checks or read `InMemoryVault` memory.
- **Encryption, Steganography, and Split Secrets:** Encrypted/steganographic payloads are not detected. Split secrets are caught only within the sliding window (last 20 calls / 8 KB tail, same session); cross-session splitting is not detected.
- **DNS Rebinding & Read-Only DBs:** Argument-level SSRF and `sql_is_single_select` checks must be paired with network egress filtering and read-only database credentials.
- **TOFU & Pseudonymisation:** MCP tool pinning trusts the first clean-looking `tools/list` response; tokenisation is pseudonymisation, not anonymisation.

### Known limitations

- `rot13` obfuscated secrets or instructions
- `reversed text` payloads
- `gzip`-compressed blobs
- `cross-session` split secrets (split-secret detection only covers the same session within the last N calls: 20 calls / 8 KB tail, 10-minute TTL)
- `split-secret audit fragments`: an earlier fragment of a split secret may already be written to the append-only audit log as an `ALLOW` entry before the second fragment arrives
- `deep nesting` beyond the configured shield recursion limit (which fails closed by blocking with an inspection-limit error rather than inspecting deeper levels)

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full threat model and trust boundaries.

## Docs

- Documentation site: [https://arbaznafees.github.io/Zenith/](https://arbaznafees.github.io/Zenith/) (live once GitHub Pages is enabled in repository settings)
- Local docs index: [docs/index.md](docs/index.md)
- Privacy reference: [docs/privacy.md](docs/privacy.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, test commands, and pull request guidelines.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting instructions and supported versions.

## License

Apache License 2.0. See [LICENSE](LICENSE).
