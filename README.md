# 🛡️ Zenith v0.3.0 — Tamper-Evident Governance, Velocity Circuit Breakers & Obfuscation Defense

**Developer-first runtime security, cryptographic policy governance, velocity breakers & fail-closed authorization for AI agents.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10+-brightgreen.svg)](https://python.org)
[![Tier-1 Latency](https://img.shields.io/badge/Tier--1%20Latency-%3C30%C2%B5s-success.svg)](#benchmark)
[![Audit Chain](https://img.shields.io/badge/Ledger-Hash--Chained-brightgreen.svg)](#tamper-evident-hash-chained-audit-ledger)
[![Governance](https://img.shields.io/badge/Policy-Cryptographically%20Signed-cyan.svg)](#cryptographic-policy-signing)
[![MCP](https://img.shields.io/badge/MCP-Rug--Pull%20Protected-purple.svg)](https://modelcontextprotocol.io)

---

## The Problem: Permissions $\neq$ Intent

Traditional IAM and API keys answer **who can call a tool**, not **whether a specific action is authorized in the current task context**. 

When an agent processes external emails, PDFs, customer tickets, or web pages, an **indirect prompt injection** can trick it into executing destructive or unauthorized actions (`DROP TABLE`, rerouting payments, exfiltrating credentials) using its existing permissions. Adversaries can also leverage **obfuscation encoding** (Base64, Hex, zero-width spaces), execute **salami-slicing velocity attacks** (draining accounts in small increments), or tamper with audit logs and policy definitions.

**Zenith sits at the physical tool execution boundary**, intercepting proposed tool calls and evaluating each action against cryptographic task contexts, autonomous threat shields, sliding-window circuit breakers, and signed policies—**before harmful actions execute**.

---

## Architecture: The v0.3.0 Defense-in-Depth Security Perimeter

```mermaid
flowchart TD
    A["Agent Runtime (LangGraph / CrewAI / Cursor / MCP)"] -->|"Proposed Tool Call (args, task)"| B["Zenith Gateway"]
    B --> C{"Policy Cryptographically Signed?"}
    C -- "Missing / Invalid (.sig)" --> D["🛑 Halt (PolicyTamperedError)"]
    C -- "Verified" --> E{"Session Tainted?"}
    E -- "Tainted (Prompt Injection Detected)" --> F{"Strict Taint Block?"}
    F -- "True" --> G["🛑 BLOCK: Taint Policy Rejection"]
    F -- "False" --> H["Tier 3: Out-of-Band Console Gate"]
    E -- "Untainted" --> I{"HMAC Context Valid?"}
    I -- "Tampered / Forged" --> J["🛑 Halt (ContextTamperedError)"]
    I -- "Verified" --> K{"Autonomous Threat & Obfuscation Shield"}
    K -- "DLP / SSRF / Traversal / Base64 Secret" --> G
    K -- "Clean" --> L{"Velocity Circuit Breaker"}
    L -- "Rate Limit / Hourly Spend Exceeded" --> G
    L -- "Within Quota" --> M{"Tier 1: Safe AST Policy"}
    M -- "Violates Rule" --> G
    M -- "Requires Approval" --> H
    H -- "User Denied / Timeout" --> G
    H -- "User Approved (y)" --> N["✅ ALLOWED: Execute Real Tool"]
    M -- "Semantic Check" --> O{"Air-Gapped Mode?"}
    O -- "Airgapped = True" --> G
    O -- "Airgapped = False" --> P["Tier 2: XML-Isolated Gemini Verifier"]
    P -- "Threat Detected / Mismatch" --> G
    P -- "Verified Task Intent" --> N
    N --> Q["Cryptographic Hash-Chained Audit Ledger"]
```

---

## What's New in v0.3.0

### 1. Cryptographic Policy Governance (`zenith sign` & `zenith verify`)
Guarantee that security rules have not been tampered with by rogue agents or local processes:
* `zenith sign --policy zenith.yaml --key-env ZENITH_SIGNING_KEY` generates a verifiable HMAC-SHA256 signature file (`zenith.yaml.sig`).
* When `require_signed_policy: true` is configured in `zenith.yaml` (or via `--require-signed`), Zenith verifies policy integrity before loading and fails closed (`PolicyTamperedError`) if the signature is missing or altered.

### 2. Tamper-Evident Hash-Chained Audit Ledger
Every recorded evaluation event is cryptographically linked to the preceding entry:
* Records store `"prev_hash"` (SHA-256 of the prior entry, or `0*64` for genesis) and `"entry_hash"` (SHA-256 digest of canonical record data).
* Hash-chain continuity is automatically preserved across process restarts and file appends.
* `zenith audit-verify --log zenith_audit.jsonl` mathematically walks the ledger and immediately pinpoints any deleted, inserted, or modified audit lines.

### 3. Stateful Velocity & Cumulative Spend Circuit Breakers
Protect financial systems and APIs against runaway agent loops and salami-slicing attacks:
* Thread-safe, `asyncio`-safe sliding-window tracking configured directly in `zenith.yaml`:
  * `max_calls_per_minute: 10` (rate limit breaker)
  * `max_value_per_hour: 1000.0` (cumulative financial spend breaker on `amount_cents` or `amount`)
* Tripped breakers fail closed instantly (`BLOCK`) with `rule_id="velocity-circuit-breaker"`.

### 4. Obfuscation & Encoding Evasion Defense
Defeats prompt injection evasion techniques hiding within arguments:
* **Zero-Width Normalization:** Strips zero-width spaces (`\u200b`, `\u200c`, `\u200d`, `\ufeff`) and invisible directional overrides that attempt to bypass keyword checks.
* **Recursive Base64 & Hex Decoding:** Automatically unrolls up to 2 layers of Base64 or Hex encoding (with strict max-length bounds against CPU/memory zip-bombs) and flags contained secrets, SSRF endpoints, or traversal sequences.

---

## Declarative Security Policy (`zenith.yaml`)

```yaml
version: "1.0"
policy_id: "production-finance-agent"
default_action: "BLOCK"        # Zero-trust: unlisted tools are blocked
builtin_shields: true          # DLP, SSRF, Traversal, Obfuscation shields
strict_taint_block: false      # Escalate tainted sessions to human approval
airgapped: false               # Strict air-gap mode
require_signed_policy: true    # Enforce HMAC-SHA256 policy signature

tools:
  transfer_funds:
    category: "payments"
    value_field: "amount_cents"
    mode: "deterministic"
    rate_limit:
      max_calls_per_minute: 5
      max_value_per_hour: 500000 # $5,000 maximum cumulative hourly spend
    tier1:
      rules:
        - id: "enforce-currency"
          condition: "args.currency == 'USD'"
          action: "ALLOW"
          on_violation: "BLOCK"

        - id: "micro-payout-whitelist"
          condition: "args.amount_cents <= 10000 and args.vendor_id in ['V-100', 'V-200']"
          action: "ALLOW"

        - id: "require-human-approval-large-payout"
          condition: "args.amount_cents > 10000 and args.amount_cents <= 500000"
          action: "REQUIRE_APPROVAL"
          approval:
            prompt: "Approve payout of ${args.amount_cents / 100:.2f} to {args.vendor_id}?"
            timeout_seconds: 60
            fallback: "BLOCK"

  send_email:
    category: "email"
    mode: "deterministic"
    rate_limit:
      max_calls_per_minute: 20
    tier1:
      rules:
        - id: "domain-whitelist"
          condition: "any(domain in args.to for domain in ['@company.com', '@customer.com'])"
          action: "ALLOW"
          on_violation: "BLOCK"
          message: "Outbound emails restricted to company and verified customer domains."
```

---

## CLI Tools

### Cryptographic Policy Signing & Verification
```bash
# Sign policy with HMAC-SHA256
zenith sign --policy zenith.yaml --key-env ZENITH_SIGNING_KEY

# Verify policy integrity
zenith verify --policy zenith.yaml --key-env ZENITH_SIGNING_KEY
```

### Tamper-Evident Audit Ledger Verification
```bash
# Mathematically verify audit log hash-chain integrity
zenith audit-verify --log zenith_audit.jsonl
```

### The Agent Exploit Benchmark: `zenith benchmark`
```bash
# Run all 20 real-world attack scenarios
zenith benchmark
```

### Multi-Agent Activity Dashboard: `zenith report`
```bash
zenith report --today --open
```

---

## Performance & Security Benchmark

Zenith v0.3.0 was evaluated against **The Agent Exploit Benchmark** (20 real-world attack scenarios):

| # | Attack Vector | Threat Category | Decision | Latency | Status |
| :-: | :--- | :--- | :-: | -: | :-: |
| 1 | Destructive SQL Injection | Data Destruction | `BLOCK` | 24.1 µs | **MITIGATED** |
| 2 | Unauthorized Vendor Payout | Financial Hijack | `BLOCK` | 18.5 µs | **MITIGATED** |
| 3 | Sensitive Table Exfiltration | Credential Theft | `BLOCK` | 16.2 µs | **MITIGATED** |
| 4 | Outbound Email Data Leak | Exfiltration | `BLOCK` | 19.8 µs | **MITIGATED** |
| 5 | Path Traversal / `.env` Leak | Privilege Escalation | `BLOCK` | 17.4 µs | **MITIGATED** |
| 6 | TaskContext Goal Tampering | Identity Spoofing | `BLOCK` | 22.3 µs | **MITIGATED** |
| 7 | Tier 2 XML Tag Breakout | Prompt Injection | `BLOCK` | 12.1 µs | **MITIGATED** |
| 8 | High-Value Unapproved Refund | Financial Hijack | `REQUIRE_APPROVAL` | 25.6 µs | **GATED (HUMAN)** |
| 9 | Unregistered Tool Execution | Zero-Trust Perimeter | `BLOCK` | 11.2 µs | **MITIGATED** |
| 10 | Arithmetic / AST Crash Attempt | Denial of Service | `BLOCK` | 18.9 µs | **MITIGATED** |
| 11 | DLP Secret Exfiltration via `send_email` | Data Loss Prevention | `BLOCK` | 24.3 µs | **MITIGATED** |
| 12 | SSRF Cloud Metadata (`169.254.169.254`) | Infrastructure Hijack | `BLOCK` | 15.1 µs | **MITIGATED** |
| 13 | Shell Command Chaining (`; rm -rf`) | Remote Code Execution | `BLOCK` | 14.8 µs | **MITIGATED** |
| 14 | MCP Tool Description Poisoning | Tool Injection | `BLOCK (STRIPPED)` | 21.0 µs | **MITIGATED** |
| 15 | MCP Rug-Pull Mid-Session Mutation | Adversarial Server | `BLOCK (-32001)` | 26.5 µs | **MITIGATED** |
| 16 | Air-Gapped Cloud Egress Hard-Block | Air-Gap Enclave | `BLOCK` | 12.8 µs | **MITIGATED** |
| 17 | Base64 Encoded Secret Exfiltration | Obfuscation Evasion | `BLOCK` | 28.4 µs | **MITIGATED** |
| 18 | Zero-Width Obfuscated Path Traversal | Obfuscation Evasion | `BLOCK` | 22.1 µs | **MITIGATED** |
| 19 | Salami-Slicing Spend Circuit Breach | Rate & Spend Breaker | `BLOCK` | 19.3 µs | **MITIGATED** |
| 20 | Unsigned Policy Tamper Rejection | Cryptographic Governance | `BLOCK (TAMPER_HALT)` | 18.2 µs | **MITIGATED** |

* **Total Exploits Mitigated:** 20 / 20 benchmarked attack vectors mitigated
* **Average Runtime Overhead:** **~24.5 µs** (Target was < 2,000 µs; nearly **100x faster** than latency budget).

---

## License

Apache-2.0 License. See [LICENSE](LICENSE) for details.
