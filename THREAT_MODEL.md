# Zenith Threat Model

## 1. Protected Assets
1. **Customer Sensitive Data (PII & Credentials):** Emails, phone numbers, Aadhaar, PAN, GSTIN, credit cards, and API secrets handled inside prompts, tool arguments, and model responses.
2. **Host & Downstream Systems:** Databases, filesystems, internal HTTP endpoints (SSRF targets), payment APIs, and shell/MCP tools invoked by AI agents.
3. **Policy & Audit Integrity:** `zenith.yaml` rules, `.sig` signatures, rollback `.state` sequence numbers, and `zenith_audit.jsonl` + `.head` checkpoints.

## 2. Trust Boundaries
- **Customer Process Boundary (Trusted):** Where `zenith.privacy`, `zenith.gateway`, `PolicyEngine`, `zenith-mcp`, and the token vault run.
- **External LLM / Cloud API Boundary (Untrusted):** Only protected (tokenised/redacted/masked) text crosses this boundary.
- **MCP Server / Tool Output Boundary (Untrusted):** Tool descriptions, schemas, and responses from external MCP servers are treated as untrusted input capable of prompt injection and rug-pull mutations.
- **Client `_meta` Boundary (Untrusted):** `_meta` / `task_context` supplied in JSON-RPC requests is logged for visibility only and never used for authorization.

## 3. Attacker Capabilities Considered
- Prompt injection inside user prompts, tool outputs, or MCP tool descriptions/schemas.
- Malicious or compromised MCP server mutating tool schemas mid-session or across restarts (rug-pull).
- Obfuscated payloads (Base64, Base64url, Base32, Hex, `\x`/`\u` escapes, HTML entities, URL encoding, zero-width/bidi Unicode, NFKC + Cyrillic/Greek homoglyph folding, >64 KB padding).
- SSRF via IPv6, IPv4-mapped IPv6, hex/octal/short/integer IPv4, userinfo, and wildcard DNS (`nip.io`, `localtest.me`).
- Tampering with local `zenith.yaml` or truncating/rewriting `zenith_audit.jsonl`.

## 4. What Zenith Does NOT Protect Against (Explicit Out-of-Scope Limits)
- **Compromised Host / Root Access:** An attacker with code execution or root/admin access in the Zenith process can bypass in-process decorators, read `InMemoryVault` memory, or tamper with local `.state`/audit files unless anchored externally. In local approval `queue` mode, anyone who can write to the approvals directory and read the signing key can forge approvals.
- **Strong Encryption / Steganography:** Arbitrary encrypted or steganographic payloads cannot be decoded or inspected by `AutonomousThreatShield`.
- **Cross-Session / Long-Window Chunking:** Split secrets are detected only within the same session's sliding window (last 20 calls / 8 KB tail, 10-minute TTL); secrets split across sessions or wider gaps are not reassembled.
- **DNS Rebinding:** Argument-time DNS checks cannot stop TOCTOU DNS rebinding; production deployments must enforce network-level egress filtering.
- **Malicious First-Contact MCP Server:** TOFU pinning (`--pin-file`) trusts the initial clean-looking `tools/list` fingerprint and `inputSchema` SHA-256 if no taint patterns match. MCP `allowed_tools` globs enforce ASCII/NFKC/whitespace-normalized names and hide unlisted tools, but do not inspect argument semantics for allowed tools unless paired with Tier 1 rules and built-in shields.
- **LLM-Judge Weaknesses:** Optional Tier 2 semantic verification depends on an external LLM and is subject to model error; deterministic Tier 1 rules and least-privilege DB/network permissions remain primary controls.
- **Auto-Discovered Public Keys:** When no explicit key is provided, `verify_policy_signature` checks `<policy_dir>/.zenith/keys/public.pem`. Signature verification with an auto-discovered key only protects against modification by someone who cannot write the key directory. Pinning `ZENITH_PUBLIC_KEY` (or storing the verification key outside the policy directory) is the production setting.
- **Remote MCP Server Trust Surface:** A remote MCP server (`zenith-mcp --remote`) is a larger trust surface than a local stdio child process: TLS terminates at the remote server, Zenith cannot inspect what a remote server sends onward to third parties, and `--remote-header-env` tokens are held in process memory for the lifetime of the proxy.
- **Card Number Detection Scope:** Luhn-verified card detection is scoped to known IIN prefixes and lengths for Visa, Mastercard, American Express, Discover, Diners Club, JCB, UnionPay, Maestro, and RuPay (`60`, `65`, `81`, `82`, `508`). Unknown or newly allocated IIN ranges are not detected.
- **Documented Evasion Corpus Misses:** `ROT13`-encoded strings and reversed secret strings are intentionally not decoded by `AutonomousThreatShield` (`38/40` caught in `zenith benchmark`).
