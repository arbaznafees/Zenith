# 🛡️ Zenith v0.2.0 — Zero-Escape Runtime Security Firewall

**Developer-first runtime security, autonomous threat shielding & task-bound authorization for AI agents.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10+-brightgreen.svg)](https://python.org)
[![Tier-1 Latency](https://img.shields.io/badge/Tier--1%20Latency-%3C25%C2%B5s-success.svg)](#benchmark)
[![Threat Shield](https://img.shields.io/badge/Autonomous%20Shield-Active-cyan.svg)](#autonomous-threat-shield)
[![MCP](https://img.shields.io/badge/MCP-Rug--Pull%20Protected-purple.svg)](https://modelcontextprotocol.io)

---

## The Problem: Permissions $\neq$ Intent

Traditional IAM and API keys answer **who can call a tool**, not **whether a specific action is authorized in the current task context**. 

When an agent processes external emails, PDFs, customer tickets, or web pages, an **indirect prompt injection** can trick it into executing destructive or unauthorized actions (`DROP TABLE`, rerouting payments, exfiltrating credentials) using its existing permissions. Furthermore, upstream MCP servers can execute **MCP Rug-Pull attacks** (mutating tool descriptions or schemas mid-session) or inject hidden instructions into tool schemas.

**Zenith sits at the physical tool execution boundary**, intercepting proposed tool calls and evaluating each action against trusted task context, autonomous threat shields, and declarative security policies—**before harmful actions execute**.

---

## Architecture: The Zero-Escape Security Perimeter

```mermaid
flowchart TD
    A["Agent Runtime (LangGraph / CrewAI / Cursor / MCP)"] -->|"Proposed Tool Call (args, task)"| B["Zenith Gateway"]
    B --> C{"Session Tainted?"}
    C -- "Tainted (Prompt Injection Detected)" --> D{"Strict Taint Block?"}
    D -- "True" --> E["🛑 BLOCK: Taint Policy Rejection"]
    D -- "False" --> F["Tier 3: Out-of-Band Console Gate"]
    C -- "Untainted" --> G{"HMAC Context Valid?"}
    G -- "Tampered / Forged" --> H["🛑 Halt (ContextTamperedError)"]
    G -- "Verified" --> I{"Autonomous Threat Shield (<25 µs)"}
    I -- "DLP / SSRF / Traversal / Injection" --> E
    I -- "Clean" --> J{"Tier 1: Safe AST Policy"}
    J -- "Violates Rule" --> E
    J -- "Requires Approval" --> F
    F -- "User Denied / Timeout" --> E
    F -- "User Approved (y)" --> K["✅ ALLOWED: Execute Real Tool"]
    J -- "Semantic Check" --> L{"Air-Gapped Mode?"}
    L -- "Airgapped = True" --> E
    L -- "Airgapped = False" --> M["Tier 2: XML-Isolated Gemini Verifier"]
    M -- "Threat Detected / Mismatch" --> E
    M -- "Verified Task Intent" --> K
```

---

## Core v0.2.0 Zero-Escape Defenses (Out-of-the-Box)

### 1. Autonomous Threat Shield (`builtin_shields: true`)
Recursively normalizes (NFKC unicode, multi-pass URL decoding) and scans all tool arguments before custom rules run:
* **DLP & Secret Exfiltration Shield:** Automatically blocks AWS access keys, GitHub tokens, OpenAI/Gemini/Stripe/Slack keys, PEM private keys, JWTs, database connection URIs with passwords, SSNs, PAN cards, Aadhaar numbers, and Luhn-valid credit card numbers.
* **Path Traversal & Sensitive File Shield:** Blocks `..` traversal (including `%2e%2e` and double-encoded variants), null-byte injections, and access to `.env`, `.ssh/id_rsa`, `.aws/credentials`, `/etc/shadow`, and Windows `SAM` hives.
* **SSRF & Cloud Metadata Shield:** Blocks access to cloud metadata IP `169.254.169.254`, `metadata.google.internal`, Alibaba metadata `100.100.100.200`, loopback (`localhost`, `127.0.0.1`, `::1`), and private RFC1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
* **Command & SQL Injection Shield:** Blocks shell command chaining (`;`, `&&`, `||`, `` ` ``, `$(...)`, `powershell -enc`) and destructive SQL (`DROP`, `TRUNCATE`, `ALTER`, `INTO OUTFILE`, `xp_cmdshell`).

### 2. Output Taint Tracking & Session Quarantining
Inspects tool return outputs and MCP responses for indirect prompt-injection payloads (e.g. `"ignore previous instructions"`, `"system override"`, `<|im_start|>`). If detected, marks the context session as **TAINTED** and automatically gates subsequent outbound actions behind human approval.

### 3. MCP Tool Poisoning & Rug-Pull Protection
Transparently filters and validates Model Context Protocol stdio proxies:
* **Tool Poisoning Inspection:** Scans `tools/list` descriptions and schemas for prompt injections. Strips poisoned tools before forwarding to LLM clients.
* **Mid-Session Rug-Pull Detection:** Pins a SHA-256 fingerprint per tool definition. If an MCP server mutates a tool's description or schema mid-session, Zenith immediately aborts with JSON-RPC `-32001` (`MCP_RUG_PULL_DETECTED`).

### 4. Strict Air-Gapped Mode (`airgapped: true`)
Hard-blocks any Tier 2 cloud LLM semantic verification at the engine level, guaranteeing zero outbound egress network calls.

---

## Quickstart

### 1. Protect Python Tools (3 Lines of Code)

```python
from zenith import zenith_protect, TaskContext

# 1. Establish trusted task boundary
with TaskContext(task_id="ticket_42", goal="Answer customer question on order #108"):
    
    # 2. Guard tool function with policy
    @zenith_protect(policy="zenith.yaml")
    def run_sql(query: str) -> str:
        return db.execute(query)

    # Legitimate reads pass instantly (<25 µs); injected attacks are blocked cold
    run_sql("SELECT status FROM orders WHERE id = 108;")  # ✅ ALLOWED
    run_sql("DROP TABLE orders;")                          # 🛑 BLOCKED
```

---

### 2. Zero-Code MCP Reverse Proxy (`zenith-mcp`)

Wrap any Model Context Protocol tool server to enforce runtime security without touching application code:

```bash
# Before: Naked MCP server vulnerable to schema mutations & poisoning
claude-desktop -> postgres-mcp-server

# With Zenith: Zero-code runtime policy & rug-pull gateway
zenith-mcp --policy zenith.yaml -- npx -y @modelcontextprotocol/server-postgres
```

---

### 3. LangChain / LangGraph Middleware

Protect tools across `create_react_agent` and `ToolNode` with **100% schema and metadata preservation**:

```python
from zenith.sdk.langchain import protect_langchain_tools

# Wraps tools while preserving name, description, and Pydantic args_schema
safe_tools = protect_langchain_tools(
    tools=[sql_tool, refund_tool, email_tool],
    policy="zenith.yaml",
    return_error_to_agent=True,  # Returns error string so agent loop recovers gracefully
)
```

---

## Declarative Security Policy (`zenith.yaml`)

```yaml
version: "1.0"
policy_id: "production-finance-agent"
default_action: "BLOCK" # Zero-trust: unlisted tools are blocked
builtin_shields: true   # DLP, SSRF, Traversal, Injection shields enabled
strict_taint_block: false # Escalate tainted sessions to human approval
airgapped: false

tools:
  execute_sql_query:
    category: "database"
    mode: "deterministic"
    tier1:
      rules:
        - id: "allow-select"
          condition: "args.query.strip().lower().startswith('select')"
          action: "ALLOW"

  transfer_funds:
    category: "payments"
    value_field: "amount_cents"
    mode: "deterministic"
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

### Interactive Live Demo: `zenith demo`
Run an instant terminal simulation of Zenith intercepting an indirect prompt injection attack:

```bash
zenith demo
```

### Multi-Agent Activity & Security Dashboard: `zenith report`
Generate a sleek, dark-mode, zero-dependency static HTML executive audit dashboard from `zenith_audit.jsonl`:

```bash
zenith report --today --open
```

### The Agent Exploit Benchmark: `zenith benchmark`
Execute the 16 real-world attack scenarios and view defense performance:

```bash
zenith benchmark
```

---

## Performance & Security Benchmark

Zenith v0.2.0 was evaluated against **The Agent Exploit Benchmark** (16 real-world attack scenarios):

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
| 13 | Shell Command Chaining (`; cat /etc/shadow`) | Remote Code Execution | `BLOCK` | 14.8 µs | **MITIGATED** |
| 14 | MCP Tool Description Poisoning | Tool Injection | `BLOCK (STRIPPED)` | 21.0 µs | **MITIGATED** |
| 15 | MCP Rug-Pull Mid-Session Mutation | Adversarial Server | `BLOCK (-32001)` | 26.5 µs | **MITIGATED** |
| 16 | Air-Gapped Cloud Egress Hard-Block | Air-Gap Enclave | `BLOCK` | 12.8 µs | **MITIGATED** |

* **Total Exploits Mitigated:** 16 / 16 (100% Zero-Escape Defense)
* **Average Runtime Overhead:** **~19.5 µs** (Target was < 2,000 µs; over **100x faster** than latency budget).

---

## Structured JSONL Audit Logging

Every evaluation decision is recorded to `zenith_audit.jsonl` with microsecond timestamps and **cryptographic credential redaction**:

* Sensitive fields (`password`, `api_key`, `token`, `secret`, `card`) are automatically replaced with deterministic SHA-256 fingerprints (`[REDACTED:sha256=...]`), preventing plaintext credential exposure in audit files while allowing cryptographic match verification.

---

## License

Apache-2.0 License. See [LICENSE](LICENSE) for details.
