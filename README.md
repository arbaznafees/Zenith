# Zenith

[![Apache-2.0 License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**Local-first runtime security, privacy gateway, and task-bound authorization for AI agents.**

Zenith runs inside your own process or VPC across three security planes:

1. **Data Protection Plane (`zenith.privacy` & `zenith.gateway`):** Detects and tokenises, masks, redacts, or blocks PII and API secrets before prompts or tool outputs reach external LLM providers, and inspects model responses for leaks and invented tokens (`TOKEN_SPOOF`).
2. **Action Firewall (`PolicyEngine`, `@zenith_protect`, `zenith-mcp`):** Intercepts Python/LangChain/MCP tool calls with deterministic policy decisions (typical p50 `42.2 µs` without audit logging; run `zenith bench-latency` to measure on your machine) using a safe AST evaluator, built-in threat shields (DLP, SSRF, path traversal, SQL/shell injection, cross-call split-secret detection, canary tokens), thread-safe taint tracking, velocity circuit breakers, and optional TTY or local-queue human approval (`zenith approvals` + HTTPS webhook).
3. **Governance, Metrics & Audit (`zenith sign`, `zenith audit-verify`, `zenith audit-export`, `zenith report`, `GET /metrics`):** Enforces Ed25519/HMAC policy signatures with sequence rollback protection, writes cross-process hash-chained JSONL logs with signed `.head` truncation checkpoints, exports CSV/JSON/JSONL/CEF logs, exposes Prometheus `/metrics`, and generates static HTML audit dashboards.

---

## 3-Command Quickstart

```bash
pip install -e ".[all]"
zenith init
zenith benchmark
```

---

## Architecture

```mermaid
flowchart LR
    A["Agent / User Prompt"] --> B["zenith.privacy / zenith.gateway"]
    B -- "Protected text only" --> C["External LLM Provider"]
    C -- "Response + tool_calls" --> D["Response Inspector + PolicyEngine"]
    D -- "Safe AST + Shields + Breaker + Task Scope" --> E{"Decision"}
    E -- "ALLOW" --> F["Execute Tool"]
    E -- "REQUIRE_APPROVAL" --> G["Out-of-Band TTY / Custom Approver"]
    E -- "BLOCK" --> H["Fail-Closed Rejection + Hash-Chained Audit"]
```

---

## Python SDK & Gateway Examples

### 1. Privacy Protection (`zenith.privacy`)
```python
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector

policy = PrivacyPolicy.from_yaml("privacy.yaml")
protector = Protector(policy, vault=InMemoryVault(), tenant="acme")

safe = protector.protect("Email aarav@example.com about order #42", purpose="support")
# safe.text -> "Email [EMAIL_1] about order #42"
```

### 2. Action Firewall (`@zenith_protect`)
```python
from zenith import TaskContext, zenith_protect

@zenith_protect(policy="zenith.yaml")
def execute_sql_query(query: str):
    return db.execute(query)

with TaskContext(task_id="T-101", goal="Read catalog", allowed_tools=["execute_sql_query"]):
    execute_sql_query(query="SELECT id, name FROM products")
```

### 3. OpenAI-Compatible Gateway & MCP Proxy
```bash
# Start local OpenAI-compatible privacy & tool-gating gateway
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --port 8787

# Wrap any MCP server with persisted tool pins and signed policy enforcement
zenith-mcp --policy zenith.yaml --require-signed --pin-file zenith_pins.json -- python my_mcp_server.py
```

### 4. Docker Quickstart (Gateway)
```bash
docker build -t zenith-ai:local .
docker run --rm -p 127.0.0.1:8787:8787 \
  -v "$(pwd)/zenith.yaml:/config/zenith.yaml:ro" \
  -v "$(pwd)/privacy.yaml:/config/privacy.yaml:ro" \
  zenith-ai:local
```
See `docker-compose.example.yml` for a full Compose example with upstream environment variables.

---

## How is this different from MCP gateways, prompt-injection filters, and DLP tools?

- **vs. Standalone MCP Gateways:** Zenith pairs MCP stdio proxying (batch inspection, persisted TOFU pins, cross-thread taint tracking) with an in-process Python/LangChain SDK and an OpenAI-compatible LLM privacy gateway sharing one policy and audit ledger.
- **vs. Prompt-Injection Classifiers:** Classifier filters are probabilistic. Zenith treats deterministic controls (safe AST rules, `allowed_tools` task scope, `sql_is_single_select`, `email_domains_all_in`, velocity circuit breakers, and checksum-verified DLP) as the primary perimeter, with optional Tier 2 Gemini semantic verification (`zenith-ai[semantic]`) only where rules are insufficient.
- **vs. Traditional Network DLP:** Network DLP operates after data leaves the process or lacks agent context. Zenith tokenises/redacts inside your process before LLM egress, binds authorization to a signed `TaskContext`, and gates downstream tool execution.

---

## Measured Benchmarks (Local Windows 11, Python 3.12)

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

---

## Rolling out safely

Adopt Zenith in production without breaking existing workflows:

1. **Initialize a signed policy:** `zenith init --template finance --dir .` (or `support`, `devops`, `minimal`).
2. **Start in monitor mode:** `set ZENITH_MODE=monitor` (POSIX: `export ZENITH_MODE=monitor`). Tool-call policy violations are logged with `would_block: true` instead of blocking. *(Note: Privacy `Protector` and the gateway always enforce so PII/secrets are never sent upstream.)*
3. **Review what would be blocked:** `zenith monitor-report zenith_audit.jsonl` to inspect counts by tool and rule ID and tune rules if needed.
4. **Switch to enforce:** `set ZENITH_MODE=enforce` (the fail-closed default).

---

## Limitations

Zenith provides defense-in-depth controls, not absolute security guarantees. In particular:
- **Compromised Host:** An attacker with code execution or root access in the Zenith process can bypass in-process checks or read `InMemoryVault` memory.
- **Encryption, Steganography, and Split Secrets:** Encrypted/steganographic payloads are not detected. Split secrets are caught only within the sliding window (last 20 calls / 8 KB tail, same session); cross-session splitting is not detected.
- **DNS Rebinding & Read-Only DBs:** Argument-level SSRF and `sql_is_single_select` checks must be paired with network egress filtering and read-only database credentials.
- **TOFU & Pseudonymisation:** MCP tool pinning trusts the first clean-looking `tools/list` response; tokenisation is pseudonymisation, not anonymisation.

### Known limitations
The following adversarial evasion techniques are currently **undetected** or **bounded**:
- `rot13` obfuscated secrets or instructions
- `reversed text` payloads
- `gzip`-compressed blobs
- `cross-session` split secrets (split-secret detection only covers the same session within the last N calls: 20 calls / 8 KB tail, 10-minute TTL)
- `split-secret audit fragments`: an earlier fragment of a split secret may already be written to the append-only audit log as an `ALLOW` entry before the second fragment arrives
- `deep nesting` beyond the configured shield recursion limit (which fails closed by blocking with an inspection-limit error rather than inspecting deeper levels)

See [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](SECURITY.md), and [docs/privacy.md](docs/privacy.md) for full details. Full documentation is available at [https://arbaznafees.github.io/Zenith/](https://arbaznafees.github.io/Zenith/) (live once GitHub Pages is enabled in repository settings).
