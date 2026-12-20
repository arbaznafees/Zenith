# Audit Log and Verification

Every `PolicyEngine.evaluate()` decision can be written to a structured JSONL ledger (`zenith_audit.jsonl`).

## Integrity and Redaction

- **Hash Chaining:** Each record stores `prev_hash` (SHA-256 of the previous record, or `GENESIS_HASH`) and `entry_hash`.
- **Keyed MACs:** When `ZENITH_AUDIT_KEY` is set, records include `entry_mac` (HMAC-SHA256 of `entry_hash`) and keyed redaction fingerprints.
- **Truncation Checkpoints:** `AuditLogger` atomically writes `<log>.head` every N entries and on `close()`.
- **Secret Masking:** Sensitive keys and DLP secret patterns are masked or redacted, and logged strings are truncated to 2 KB.

## CLI Verification and Reporting

Verify log integrity:

```bash
zenith audit-verify --log zenith_audit.jsonl
```

Generate a static dark-mode HTML dashboard:

```bash
zenith report --input zenith_audit.jsonl --out zenith_report.html
```
