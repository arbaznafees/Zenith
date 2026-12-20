# Audit Export

Export verified Zenith audit records to CSV, JSON, JSONL, or CEF for SIEM ingestion or compliance review.

## Usage

```bash
zenith audit-export zenith_audit.jsonl --format csv --output audit.csv
zenith audit-export zenith_audit.jsonl --format cef --decision BLOCK --output blocks.cef
zenith audit-export zenith_audit.jsonl --format json --since 2026-01-01T00:00:00+00:00 --tool payout_vendor
```

## Verification and Safety Guarantees

- **Hash-Chain Verification:** By default, `zenith audit-export` verifies the hash chain and `.head` checkpoint before exporting and exits non-zero if tampering or truncation is detected.
- **`--no-verify`:** Bypasses verification, prints a warning to stderr, and marks exported records with `verified: false` (or `cs4=false` in CEF).
- **Redaction Preserved:** Exports only contain fields already stored in the audit log (such as `[REDACTED]` and `[REDACTED:SPLIT_SECRET]`).
- **CSV Formula Injection:** String cells starting with `=`, `+`, `-`, or `@` are prefixed with `'` so spreadsheets do not execute them as formulas.
- **CEF Escaping:** Header `\` and `|` characters and extension `\`, `=`, and newlines are escaped per the CEF specification.
- **Overwrite Protection:** Refuses to overwrite an existing `--output` file unless `--force` is passed.
