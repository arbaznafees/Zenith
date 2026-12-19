# Changelog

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
