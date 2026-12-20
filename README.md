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

- **Data Protection Plane ([Privacy Quickstart](docs/quickstart/privacy.md), [Gateway Quickstart](docs/quickstart/gateway.md)):** Detects and tokenises, masks, redacts, or blocks PII (including Indian Aadhaar, PAN, GSTIN, Voter ID, Driving Licence, and Bank Account numbers) and API secrets before prompts or tool outputs reach external LLM providers.
- **Action Firewall ([Decorator Quickstart](docs/quickstart/decorator.md), [MCP Proxy Quickstart](docs/quickstart/mcp-proxy.md), [Remote MCP Guide](docs/guides/remote-mcp.md)):** Evaluates Python, LangChain, stdio MCP, and remote Streamable HTTP MCP tool calls against deterministic AST rules, built-in threat shields, session taint tracking, canary tokens, and velocity circuit breakers.
- **Governance and Audit ([Audit Concepts](docs/concepts/audit.md), [Approvals Guide](docs/guides/approvals.md)):** Verifies Ed25519/HMAC policy signatures, writes hash-chained JSONL audit logs with `.head` checkpoints, exports filtered CSV/JSON/JSONL/CEF reports, and supports TTY or signed file-based human approvals.

## Quickstart (5-Minute Path)

```bash
pip install "zenith-ai[all]"
zenith init --template support
zenith doctor
export ZENITH_UPSTREAM_URL="https://api.openai.com/v1"
export ZENITH_UPSTREAM_API_KEY="sk-..."
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --host 127.0.0.1 --port 8787
```

Point any OpenAI-compatible client at `http://127.0.0.1:8787/v1` and inspect `zenith_audit.jsonl` with `zenith audit-verify`. See [docs/getting-started.md](docs/getting-started.md) for the full walkthrough.

Runnable examples: [decorator_basic.py](examples/decorator_basic.py), [privacy_protect.py](examples/privacy_protect.py), [mcp_claude_desktop.json](examples/mcp_claude_desktop.json), [gateway_openai_sdk.py](examples/gateway_openai_sdk.py), and the [before/after support agent demo](examples/support_agent/README.md) (`python -m examples.support_agent.run_attacks`).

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

Run `zenith benchmark`, `zenith bench-fp`, `zenith bench-latency`, and `zenith bench-gateway` to reproduce locally:

- **Attack Regression Suite:** 20/20 known regression vectors mitigated.
- **Evasion Corpus:** 38/40 adversarial bypass probes caught (2 known bypasses explicitly reported: ROT13 and reversed strings).
- **Benign Corpus False-Positive Rate (`tests/corpus/benign.jsonl`):** 0/210 (`0.00%`) after tuning credit-card IIN prefixes and per-tool `shields.injection.fields` scoping.
- **Latency (`zenith bench-latency`, 1000 iterations, median of 3 runs):**
  - Audit OFF: p50 `105.1 µs`, p95 `277.5 µs`, p99 `500.2 µs`
  - Audit ON: p50 `2826.4 µs`, p95 `5996.0 µs`, p99 `8730.0 µs`
  - MCP Proxy Check: p50 `84.3 µs`, p95 `212.6 µs`, p99 `878.8 µs`
  - Audit ON is slower because every decision acquires a cross-process file lock, computes a SHA-256 hash-chain/MAC entry, and flushes/fsyncs the JSONL record to disk.
- **Gateway Overhead (`zenith bench-gateway`, 64 requests per concurrency level, median of 3 runs):**
  - Concurrency 1: Direct p50 `0.68 ms`, Gateway p50 `2.03 ms`, Added p50 `1.21 ms`, `393.0 req/s`
  - Concurrency 8: Direct p50 `0.60 ms`, Gateway p50 `1.87 ms`, Added p50 `1.26 ms`, `493.6 req/s`
  - Concurrency 32: Direct p50 `0.62 ms`, Gateway p50 `2.41 ms`, Added p50 `1.74 ms`, `395.7 req/s`
- Measured on a Windows laptop (`Windows-11-10.0.26300-SP0 / Intel64 Family 6 Model 151 Stepping 2, GenuineIntel / Python 3.12.2`); numbers vary with machine load, run `zenith bench-latency` and `zenith bench-gateway` on your own hardware.

## Limitations

- **Compromised Host:** An attacker with code execution or root access in the Zenith process can bypass in-process checks or read `InMemoryVault` memory.
- **Encryption, Steganography, and Split Secrets:** Encrypted/steganographic payloads are not detected. Split secrets are caught only within the sliding window (last 20 calls / 8 KB tail, same session); cross-session splitting is not detected.
- **DNS Rebinding & Read-Only DBs:** Argument-level SSRF and `sql_is_single_select` checks must be paired with network egress filtering and read-only database credentials.
- **TOFU & Pseudonymisation:** MCP tool pinning trusts the first clean-looking `tools/list` response; tokenisation is pseudonymisation, not anonymisation.

### Known limitations

- **Buffered streaming (`stream: true`):** Streaming responses are buffered from a `stream: false` upstream call and inspected before SSE chunks are emitted, so time-to-first-token equals full generation time.
- **Remote MCP (`zenith-mcp --remote`):** Deprecated 2024 HTTP+SSE transport, Zenith acting as an HTTP MCP server, and OAuth flows are not supported; TLS terminates at the remote server.
- **Context-gated Indian IDs (`VOTER_ID`, `DRIVING_LICENCE`, `BANK_ACCOUNT`):** None of these formats have public checksums; detection relies on regexes and nearby keywords (`60`-char window).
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
- Scope comparison: [docs/comparison.md](docs/comparison.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, test commands, and pull request guidelines.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting instructions and supported versions.

## License

Apache License 2.0. See [LICENSE](LICENSE).
