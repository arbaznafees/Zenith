# Changelog

## [0.11.0] - 2026-12-21
### Added
- **Regex Robustness & ReDoS Guards (`tests/unit/test_regex_robustness.py`):**
  - Fixed $O(N^2)$ backtracking in UPI/email candidate regexes, rejected `\ufffd` replacement characters in `_is_mostly_printable`, optimized `verhoeff_verify`/`luhn_verify` ASCII digit extraction, and deduplicated identical decoded obfuscation chunks.
- **Property-Based Fuzz Tests (`tests/unit/test_property_based.py`):**
  - Added Hypothesis property tests for `Protector` tenant/purpose isolation, `PolicyLoader.load_from_yaml_string` error handling, `BuiltinRegexDetector` Unicode safety, and `render_audit_export` JSONL round-tripping; kept `hypothesis` in `[dev]` only (excluded from `[all]`).
- **Expanded Evasion Corpus & Homoglyph Folding (`src/zenith/cli/benchmark.py`, `src/zenith/core/shields.py`):**
  - Expanded the Evasion Corpus from 12 to 40 probes (`38/40` / `95.0%` caught; `ROT13` and reversed strings remain documented misses) and added deterministic Cyrillic/Greek homoglyph folding in `normalize_text`.
  - Extended `tests/corpus/benign.jsonl` to 210 samples with base64/URL/hex/Unicode look-alikes (`zenith bench-fp`: `0/210` / `0.00%`).
- **Audit Log Rotation & Retention (`src/zenith/core/audit.py`, `src/zenith/core/export.py`):**
  - Added optional size-based rotation (`ZENITH_AUDIT_MAX_BYTES` / `audit_max_bytes`, default off) with continuous SHA-256 hash chaining across `.segNNNNNN.jsonl` segments, cross-segment `verify_audit_log` / `audit-export`, and optional whole-segment retention (`ZENITH_AUDIT_MAX_SEGMENTS` / `audit_max_segments`) with signed `.head` retention markers.

## [0.10.0] - 2026-12-21
### Added
- **Remote MCP over Streamable HTTP (`zenith-mcp --remote`, Experimental):**
  - Added Streamable HTTP client transport (`src/zenith/proxy/mcp_remote.py`) implementing MCP `2025-03-26` / `2025-11-25` `POST` (`application/json` and `text/event-stream`), `Mcp-Session-Id` tracking, and `DELETE` on shutdown.
  - Enforces HTTPS-only (plain HTTP only on localhost with `--allow-insecure-localhost`), always-on TLS verification, no redirects, no embedded URL credentials, bounded timeouts/sizes, `--remote-header-env NAME=ENVVAR` secret isolation, scoped `--pin-file` keys (`__scopes__`), and `zenith doctor` checks.
  - Not supported: deprecated 2024 HTTP+SSE transport, Zenith as an HTTP MCP server, and OAuth flows.
- **Additional Indian ID Detectors (`zenith.privacy`, Experimental):**
  - Added context-gated `VOTER_ID` (EPIC), `DRIVING_LICENCE`, and `BANK_ACCOUNT` (with IFSC proximity boost) detectors; none of these formats have public checksums.
  - Extended `tests/corpus/benign.jsonl` to 202 look-alike samples (`zenith bench-fp`: 0/202 / 0.00% after tuning Luhn credit-card candidate matching to major card IIN prefixes).

## [0.9.0] - 2026-12-21
### Added
- **Before/After Support Agent Demo (`examples/support_agent/`):**
  - Added runnable 10-scenario before/after demo (`python -m examples.support_agent.run_attacks`), simulated tools, `tests/unit/test_support_agent_demo.py`, and `docs/guides/support-agent-demo.md`.
- **Honest Scope Comparison (`docs/comparison.md`):**
  - Added scope comparison against Microsoft Presidio, LLM Guard, NVIDIA NeMo Guardrails, Microsoft Agent Governance Toolkit, MCPKernel, and Snyk Agent Scan (`mcp-scan`).
- **API Stability Policy & Snapshot Tests (`docs/api-stability.md`, `tests/unit/test_api_stability_snapshot.py`):**
  - Documented `Stable`, `Experimental`, and `Internal` surfaces and added snapshot tests for `zenith.__all__`, CLI commands, and `ZenithPolicy` fields.
- **Live Provider Check (`examples/check_provider.py`, `docs/guides/live-provider-check.md`):**
  - Added OpenAI-compatible provider verification script for non-streaming, streaming, PII/Aadhaar, audit-log redaction, and tool-call checks.

## [0.8.0] - 2026-12-20
### Added
- **Buffered Gateway Streaming (`zenith.gateway`):**
  - `POST /v1/chat/completions` now accepts `stream: true` and `stream_options.include_usage`, calls upstream with `stream: false`, inspects/restores/gates the full response before emitting anything, and streams OpenAI-compatible SSE `chat.completion.chunk` events + `data: [DONE]`.
- **Diagnostics & Complete Init (`zenith doctor`, `zenith init`):**
  - Added `zenith doctor [--policy] [--privacy-policy] [--json] [--check-upstream]` checking Python version, optional extras, policy YAML/schema/unknown-key spelling hints, signatures, key permissions, `ZENITH_MODE`, audit log chain/writability, approval queue config, canaries, privacy policy, and upstream URL.
  - Extended `zenith init` to also generate `privacy.yaml`, `.env.example`, add `.env` to `.gitignore`, and print next commands (`zenith doctor`, `zenith demo`, `zenith gateway`).
- **Clear First-Run Errors (`zenith.core.errors`):**
  - Added concise cause-and-fix error formatting without tracebacks for expected user/config errors (with `--debug` / `ZENITH_DEBUG=1` to restore tracebacks) and secret redaction.
- **Gateway Operations (`/healthz`, `/readyz`, `zenith bench-gateway`):**
  - Added unauthenticated `GET /healthz` and `GET /readyz` probes, `Dockerfile` `HEALTHCHECK`, and `zenith bench-gateway` concurrency benchmark.
- **Documentation:**
  - Added `docs/getting-started.md`, `docs/operations.md`, `docs/troubleshooting.md`, and `docs/compatibility.md`.

## [0.7.1] - 2026-12-20
### Changed
- README rewrite for public release.
- Community files (`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue/PR templates, and `dependabot.yml`).
- Runnable examples under `examples/`.
- Package typing metadata (`src/zenith/py.typed` and `Typing :: Typed` classifier).
- Docs consistency fixes.

## [0.7.0] - 2026-12-20
### Added
- **Audit Export (`zenith audit-export`):**
  - Added `zenith audit-export <audit_log> --format csv|json|jsonl|cef` with `--since`, `--until`, `--decision`, `--tool`, `--output`, `--no-verify`, and `--force`.
  - Verifies hash chain and `.head` checkpoint before export by default; neutralizes CSV formula injection (`=`, `+`, `-`, `@`) and escapes CEF fields.
- **Prometheus Metrics (`zenith.core.metrics`, `GET /metrics`):**
  - Added thread-safe bounded-label counters (`zenith_decisions_total`, `zenith_rule_hits_total`, `zenith_privacy_entities_total`, `zenith_gateway_requests_total`) and Prometheus text-format renderer.
  - Added authenticated `GET /metrics` endpoint to `zenith.gateway`.
- **Local Approval Queue & Webhook Notifications (`zenith approvals`):**
  - Added optional `approval` block (`mode: tty | queue`, `directory`, `timeout_seconds`, HTTPS-only `notify_webhook`) in `zenith.yaml`.
  - Added HMAC-signed pending/decision files with single-use consumption, expiry checks, Slack-compatible HTTPS webhooks (5s timeout, no redirects, 1 retry), and `zenith approvals list|show|approve|deny`.
- **Canary Tokens (`zenith canary generate`, `zenith.core.canary`):**
  - Added non-functional decoy token generation (`aws`, `github`, `generic`) stored in `.zenith/canaries.json`.
  - Added raw and decoded canary detection (`canary-token-triggered`, `canary: true`, `[REDACTED:CANARY]` audit masking).

## [0.6.0] - 2026-12-20
### Added
- **MCP Tool Allow-Lists & `inputSchema` Pinning (`zenith.proxy.mcp_stdio`):**
  - Added optional `mcp.servers.<name>.allowed_tools` (exact names or `fnmatch` globs) and `deny_unlisted` in `zenith.yaml` to filter `tools/list` responses and block unlisted `tools/call` requests (`mcp-tool-not-allowed`, with `monitor` mode logging).
  - Enforced strict case-sensitive, NFKC, ASCII, and whitespace normalization on MCP tool names to prevent allow-list bypasses.
  - Extended `--pin-file` persistence to pin canonical `inputSchema` SHA-256 hashes alongside tool fingerprints, with backward-compatible upgrade of legacy pin files.
- **Packaging, Docker, and Documentation:**
  - Completed `pyproject.toml` metadata, added PyPI Trusted Publishing workflow (`.github/workflows/release.yml`), and verified wheel installation in a clean virtual environment.
  - Added multi-stage `Dockerfile`, `.dockerignore`, `docker-compose.example.yml`, and a CI Docker build job.
  - Added MkDocs Material documentation site (`mkdocs.yml`, `docs/`) and GitHub Pages workflow (`.github/workflows/docs.yml`).

## [0.5.0] - 2026-12-20
### Added
- **Monitor Mode (`enforce` / `monitor`) & `zenith monitor-report`:**
  - Added `mode` support on `PolicyEngine`, `ZenithPolicy.mode` (included in signed policy content), `ZENITH_MODE` env var, `zenith-mcp --mode`, and `zenith gateway --mode`.
  - In `monitor` mode, `PolicyEngine` logs `mode="monitor"`, `would_block=true`, and `would_have` while returning `ALLOW` (`enforced=False`) without prompting; invalid modes fail closed to `enforce` with a warning.
  - Added `zenith monitor-report <audit_log>` to summarize would-have-blocked decisions by tool and rule ID.
- **`zenith init` Policy Templates (`zenith.templates`):**
  - Added `zenith init --template finance|support|devops|minimal --dir <dir> [--force]`, generating signed `zenith.yaml`, `.zenith/keys/` Ed25519 keypair (`0600` private key), `zenith.yaml.sig`, and `.gitignore` entry.
- **Cross-Call Split-Secret Detection (`SplitSecretDetector`):**
  - Added in-memory, thread-safe, session-isolated sliding-window detection (last 20 calls / 8 KB tail / 10-minute TTL) for high-confidence secrets split across consecutive tool calls or multiple fields in a single call.

### Security
- Privacy `Protector.protect` and the gateway always enforce regardless of `ZENITH_MODE` so raw PII/secrets are never forwarded upstream.
- Split-secret audit records mask detected fragments (`[REDACTED:SPLIT_SECRET]`) and never persist session window state to disk.

### Changed
- Evasion Corpus now catches `Split Secret Across Calls` (`10/12` caught; `ROT13` and `Reversed Secret String` remain known bypasses).

## [0.4.1] - 2026-12-20
### Security & Reliability
- **Gateway Allow-list, Auth, Size & Schema Protection (`zenith.gateway`):**
  - Built upstream payloads strictly from an allow-list of OpenAI chat-completion keys (dropping `user` and `metadata`).
  - Added `GatewayConfig.api_keys` (`Authorization: Bearer` with `hmac.compare_digest`, HTTP 401) and `max_body_bytes` (default 1 MB, HTTP 413).
  - Protected `messages[].name`, `tools[].function.description`, nested strings in `tools[].function.parameters`, and `image_url` parts (rejecting entities, non-`https`, and `data:` URLs unless `allow_insecure_image_urls=True`).
  - Restored allowed tokens in model-proposed tool call string leaves before `PolicyEngine` evaluation and forwarded restored arguments only when `ALLOW`.
- **Vault Concurrency & Key Separation (`EncryptedFileVault`):**
  - Used `BEGIN IMMEDIATE`, a `counters(tenant, entity, n)` table, plain `INSERT` (no `INSERT OR REPLACE`), HKDF-derived separate HMAC and Fernet keys, and `purge_expired()` (also run on `put()`).
- **Protect Ordering (`Protector.protect`):**
  - Deferred all `vault.put` calls until after the entire text is cleared of `BLOCK` spans.
- **Typing & Docs:**
  - Guarded `msvcrt.getwche` with `sys.platform == "win32"` and a POSIX fallback in `tty_prompt.py`.
  - Added a `Known limitations` section to `README.md` covering `rot13`, `reversed text`, `gzip`, and `deep nesting`.

- **Tests & Hygiene:**
  - Added `tests/unit/test_gateway_vault_hardening.py` and `tests/unit/test_gateway_vault_attacks.py` covering gateway schema allow-listing, size/auth limits, tool-call restoration, 16-process SQLite vault concurrency, protector block ordering, and version-agnostic test checks.
  - Added `.hypothesis/` to `.gitignore`.
### Fixed
- **Evaluator null-byte handling:** `SafeASTEvaluator` now rejects expressions containing null bytes with `UnsafeExpressionError` on every Python version. On Python 3.10, `ast.parse` raised an uncaught `ValueError` for this input. Found by CI, covered by a regression test.
- **Gateway:** `stop`, `tool_choice` and `response_format` strings are now protected, scalar request keys are type-validated (HTTP 400 on bad types), and a warning is logged when `api_keys` is empty.
- **Vault:** SQLite lock contention is retried with backoff (`database is locked`), and WAL mode is only set when needed. Fixes a flaky multi-process failure on slower Windows runners.
- **CLI:** `zenith demo` crashed when launched through the installed console script. Entry point is now `zenith.cli.main:main`.
- **Windows:** explicit UTF-8 encoding for file I/O and console output; CLI no longer crashes under a cp1252 console.
- **Python 3.10 compatibility:** `tomli` fallback for `tomllib`; CI now passes on Python 3.10-3.13 across Ubuntu, Windows and macOS.

### Changed
- Removed unmeasured latency claims from the README, demo and benchmark output. Latency figures now come from `zenith bench-latency` and state the machine they were measured on. The demo shows warm-run latency.
- The benchmark is now the "Attack Regression Suite" with a separate Evasion Corpus (9/12 caught; split, rot13 and reversed secrets are documented as undetected).
- Line endings normalized via `.gitattributes`; test import cleanup.

## [0.4.0] - 2026-12-20
### Added
- `zenith.privacy` data protection plane: `Protector`, `PrivacyPolicy`, `InMemoryVault`, `EncryptedFileVault` (Fernet + HMAC-indexed SQLite), `BuiltinRegexDetector`, `CustomTermsDetector`, optional `PresidioDetector`, adaptive per-task disclosure, `TOKEN_SPOOF` response inspection, and heuristic `RiskReport`.
- `zenith.gateway` OpenAI-compatible FastAPI proxy (`/v1/chat/completions`) protecting outbound messages/tool results and gating model-proposed `tool_calls` via `PolicyEngine`.
- CLI commands: `zenith protect`, `zenith demo-privacy`, `zenith gateway`, `zenith explain`, `zenith bench-fp`, `zenith bench-latency`, `zenith keygen`.
- Policy helpers: `email_domains_all_in`, `sql_is_single_select`, `is_finite_number`, `non_negative`.
- Signed `allowed_tools` and `max_calls` task scope in `SignedTaskContext`.
- Verhoeff Aadhaar checksum, GSTIN mod-36 checksum, IFSC, UPI ID, contextual Indian mobile, and per-tool `shields` field scoping.
- Hypothesis property-based tests, benign corpus (`tests/corpus/benign.jsonl`), `LICENSE`, `SECURITY.md`, `THREAT_MODEL.md`, `docs/privacy.md`.

### Security Fixes
- Enforced policy signature verification outside untrusted YAML (`require_signed`, `ZENITH_REQUIRE_SIGNED_POLICY`, `.sig` auto-verification, single-read bytes check, Ed25519 + sequence rollback protection).
- Fixed >4 KB audit tail-chain reset, added cross-process file locking, signed `.head` truncation checkpoints, keyed `ZENITH_AUDIT_KEY` entry MACs and redaction, DLP masking over all logged strings, and 2 KB string truncation.
- Hardened `zenith-mcp` against batch-call bypasses, malformed JSON/params, cross-thread taint loss (`TaintState`), untrusted `_meta` context forging, and cross-restart rug-pulls (`--pin-file`).
- Hardened approval prompts (`sanitize_terminal_text`, wrapped box preserving decisive fields, `Approver` protocol, timeout/fallback honoring).
- Fixed stored XSS in `zenith report` HTML output and added CSP header.
- Rewrote SSRF IPv4/IPv6 parser and fail-closed shield depth/size inspection limits.

## [0.3.0] - 2026-11-23
- Added HMAC policy signing, hash-chained audit logs, velocity circuit breakers, and recursive Base64/Hex obfuscation defense.
