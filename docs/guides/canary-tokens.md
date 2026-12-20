# Canary Tokens

Canary tokens are non-functional decoy credentials planted in agent context, test fixtures, or workspace files to detect unauthorized exfiltration attempts.

## Generating Decoys

```bash
zenith canary generate --type aws --count 1
zenith canary generate --type github --count 1
zenith canary generate --type generic --count 2
```

- `aws`: `AKIA` + `CANARY` + 10 random uppercase alphanumeric characters (non-functional; cannot authenticate to AWS).
- `github`: `ghp_ZENITHCANARY` + 24 random alphanumeric characters (non-functional; not issued by GitHub).
- `generic`: `zn_canary_` + 24 random hex characters.

Tokens are stored in `.zenith/canaries.json` (ignored by `.gitignore`), with permissions restricted to the current user (`icacls` on Windows, `0600` on POSIX, best-effort fallback if unsupported).

## Runtime Detection

- Tool arguments (raw, normalized, Base64, and URL-encoded) and gateway requests/responses are checked against `.zenith/canaries.json`.
- Matches return `BLOCK` with `rule_id="canary-token-triggered"` and write an audit entry with `canary: true` and `[REDACTED:CANARY]` (never the raw canary value).
- In `monitor` mode, `PolicyEngine` logs `would_block=true` and emits a stderr warning once per canary hit; the gateway always enforces (`403`).

## Limitations

- Canary detection only catches reuse of known planted values stored in `.zenith/canaries.json` (or `ZENITH_CANARIES_FILE`).
- It does not prove whether exfiltration occurred outside Zenith's inspection boundary.
