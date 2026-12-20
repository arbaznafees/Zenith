# Changelog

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
  - Added `tests/unit/test_v041_hardening.py` and `tests/unit/test_v041_attack_verification.py` covering gateway schema allow-listing, size/auth limits, tool-call restoration, 16-process SQLite vault concurrency, protector block ordering, and version-agnostic test checks.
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
- Hypothesis property-based tests, benign corpus (`tests/corpus/benign.jsonl`), `LICENSE`, `SECURITY.md`, `THREAT_MODEL.md`, `docs/privacy.md`, `docs/REVIEW_FIXES.md`.

### Security Fixes (Phase 1 & 2)
- Enforced policy signature verification outside untrusted YAML (`require_signed`, `ZENITH_REQUIRE_SIGNED_POLICY`, `.sig` auto-verification, single-read bytes check, Ed25519 + sequence rollback protection).
- Fixed >4 KB audit tail-chain reset, added cross-process file locking, signed `.head` truncation checkpoints, keyed `ZENITH_AUDIT_KEY` entry MACs and redaction, DLP masking over all logged strings, and 2 KB string truncation.
- Hardened `zenith-mcp` against batch-call bypasses, malformed JSON/params, cross-thread taint loss (`TaintState`), untrusted `_meta` context forging, and cross-restart rug-pulls (`--pin-file`).
- Hardened approval prompts (`sanitize_terminal_text`, wrapped box preserving decisive fields, `Approver` protocol, timeout/fallback honoring).
- Fixed stored XSS in `zenith report` HTML output and added CSP header.
- Rewrote SSRF IPv4/IPv6 parser and fail-closed shield depth/size inspection limits.

## [0.3.0] - 2026-11-23
- Added HMAC policy signing, hash-chained audit logs, velocity circuit breakers, and recursive Base64/Hex obfuscation defense.
