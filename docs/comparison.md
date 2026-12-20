# Scope Comparison

*Status as of 2026-12-21. Statements about other projects are based on their public repositories and documentation.*

## What Each Tool Is For

- **[Zenith](https://github.com/arbaznafees/Zenith):** Local-first runtime security toolkit, OpenAI-compatible privacy gateway, `zenith-mcp` stdio proxy, and task-bound tool-call firewall with hash-chained audit logs.
- **[Microsoft Presidio](https://github.com/microsoft/presidio) (`data-privacy-stack/presidio`):** Framework for PII detection and anonymization in text and images using regexes, context words, and NLP/NER models (such as spaCy or Transformers).
- **[LLM Guard](https://github.com/protectai/llm-guard):** Input and output scanner suite for LLM prompts and responses (PII anonymization, secrets, prompt injection, toxicity, gibberish, and JSON/URL checks). Note: Protect AI has archived the `protectai/llm-guard` repository.
- **[NVIDIA NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails):** Programmable guardrails toolkit using Colang (`config.yml` and dialog flows) for input, topical/dialog, retrieval, execution, and output rails.
- **[Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit):** Open-source toolkit for autonomous agent policy enforcement, zero-trust identity, execution sandboxing, and tamper-evident audit logging.
- **[MCPKernel](https://github.com/piyushptiwari1/mcpkernel):** Open-source MCP and Agent-to-Agent (A2A) security gateway with policy enforcement, taint tracking, sandboxing, and Sigstore audit logging.
- **[Snyk Agent Scan (formerly `mcp-scan`)](https://github.com/snyk/agent-scan):** Security scanner for MCP client configurations (`Claude`, `Cursor`, `Windsurf`) that inspects tool descriptions for prompt injections, checks packages, and detects rug-pull changes.

## Feature-Scope Comparison

| Capability | Zenith | Presidio | LLM Guard | NeMo Guardrails | Agent Gov. Toolkit | MCPKernel | Snyk Agent Scan |
|---|---|---|---|---|---|---|---|
| **PII masking** | Regex + checksum tokenise/mask/redact/block (`zenith.privacy`) | Yes (NER + regex anonymizers) | Yes (`Anonymize` / `Sensitive` scanners) | Via output/input rails (incl. Presidio integration) | No primary focus | Focused on exfiltration/taint | No |
| **Indian ID detectors** | Built-in Verhoeff Aadhaar, PAN, GSTIN, Indian mobile | Opt-in `InAadhaarRecognizer`, `InPanRecognizer`, Passport/Voter | Not built-in by default | Not built-in | Not specified | Not specified | No |
| **Tool-call policy** | Deterministic AST rules + built-in shields + approval queue | No | No (text/prompt/output scanners) | Execution rails + Colang | Yes (policy enforcement) | Yes (policy + taint) | Static/config inspection |
| **MCP proxy & pinning** | `zenith-mcp` stdio proxy + allow-lists + `inputSchema` SHA-256 pins | No | No | No | Agent/tool governance | Yes (MCP/A2A gateway) | Config & rug-pull scanner |
| **Audit log** | Hash-chained JSONL + `.head` checkpoint + CSV/JSON/CEF export | No | Application logging | Application logging | Tamper-evident audit logging | Sigstore audit logging | Scan reports |
| **Local-first** | Yes (pure Python hot path; no network unless Tier 2 Gemini enabled) | Yes | Yes | Yes (calls configured LLM/models) | Yes | Yes | Yes (local scan + optional API) |
| **Language & license** | Python, Apache-2.0 | Python, MIT | Python, MIT (archived) | Python, Apache-2.0 | Python / multi-component, MIT | Python / Go / multi-component, Apache-2.0 | Python, Apache-2.0 |

## Use Zenith when ...

- You need a single local Python package combining PII/secret protection, an OpenAI-compatible gateway, tool-call policy rules, and a stdio MCP proxy (`zenith-mcp`).
- You handle Indian PII (`AADHAAR` with Verhoeff checksum, `PAN`, `GSTIN`, `+91` mobile) alongside standard secrets without running an external NER model on the hot path.
- You want a hash-chained JSONL audit log with offline verification (`zenith audit-verify`) and CSV/CEF export (`zenith audit-export`).

## Use something else when ...

- **You need ML-based NER PII detection out of the box** (person names, organizations, addresses across languages without maintaining custom word lists): use **Presidio** with spaCy/Transformers.
- **You need multi-turn conversational / topical dialog rails** (keeping a chatbot on-topic with Colang flows): use **NVIDIA NeMo Guardrails**.
- **You want a hosted / managed SaaS guardrail service** or **non-Python native SDKs** without running a sidecar gateway: Zenith only ships a Python SDK and an HTTP/stdio proxy.
- **You need static auditing of existing MCP client config files** across Cursor/Windsurf/Claude without wrapping servers in a stdio proxy: use **Snyk Agent Scan (`mcp-scan`)**.

## Can they be combined?

Yes. These tools address complementary layers:

- **Zenith + Presidio:** Zenith's optional `privacy` extra integrates Presidio for NER-backed entity detection while keeping Zenith's vault, gateway, and policy engine.
- **NeMo Guardrails + Zenith:** Use NeMo Guardrails for conversational/topical rails and `@zenith_protect` or `zenith-mcp` at the tool-execution boundary.
- **Snyk Agent Scan + `zenith-mcp`:** Run `agent-scan` in CI or developer workstations to audit MCP configurations, and run `zenith-mcp` at runtime to enforce allow-lists and pin `inputSchema` hashes.
