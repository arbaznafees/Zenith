# Operations Guide

## Production Checklist

- Run `zenith doctor` and resolve every `FAIL`.
- Keep `require_signed_policy: true` in `zenith.yaml`, sign every policy change with `zenith sign --policy zenith.yaml`, and pin the public key via `ZENITH_PUBLIC_KEY` (stored outside the policy folder) rather than relying on `.zenith/keys/public.pem` auto-discovery.
- Set `ZENITH_MODE=enforce` before handling live traffic.
- Configure `GatewayConfig(api_keys=[...])` before binding the gateway to a non-localhost interface.
- Use `https://` for `ZENITH_UPSTREAM_URL` in production.
- Monitor `/healthz` (liveness, HTTP 200) and `/readyz` (readiness, HTTP 200 when policy and vault are loaded, 503 otherwise). Neither endpoint requires auth or exposes version/config details.

## Monitor-then-Enforce Rollout

1. Set `ZENITH_MODE=monitor` in your staging or canary environment.
2. Run traffic and inspect would-be violations with `zenith monitor-report zenith_audit.jsonl`.
3. Tune `zenith.yaml` rules to eliminate false positives.
4. Switch to `ZENITH_MODE=enforce`.

Note: Privacy protection (`Protector.protect` and `zenith gateway` input checks) always enforces even in monitor mode so raw PII and secrets are never sent upstream.

## Audit Log Growth and Manual Archiving

Measured with `PolicyEngine` writing to `zenith_audit.jsonl` (1,000 `execute_sql_query` evaluations):

- **Average size per entry:** `818.6 bytes`
- **Size per 1,000 decisions:** `818,594 bytes` (`799.4 KiB`)

Automatic log rotation is **not implemented** because deleting or rotating mid-file breaks the SHA-256 hash chain. Use this manual archive procedure:

1. Verify the current ledger before rotating:
   ```bash
   zenith audit-verify --log zenith_audit.jsonl --head zenith_audit.jsonl.head
   ```
2. Export a filtered or archival copy if needed:
   ```bash
   zenith audit-export zenith_audit.jsonl --format jsonl --output archive/zenith_audit_2026-12.jsonl
   ```
3. Stop the writer process, move `zenith_audit.jsonl` and `zenith_audit.jsonl.head` to cold archive storage, and start a fresh `zenith_audit.jsonl` on restart.

## Running as a Service

### Docker and Compose

Build and run with the included `Dockerfile` (includes a `HEALTHCHECK` against `/healthz`) and `docker-compose.example.yml`:

```bash
docker compose -f docker-compose.example.yml up -d
```

### systemd Unit Example (untested)

> Note: This systemd unit is provided as a template and has not been tested on a Linux systemd host.

```ini
[Unit]
Description=Zenith Privacy and Action Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=zenith
WorkingDirectory=/opt/zenith
EnvironmentFile=/opt/zenith/.env
ExecStart=/opt/zenith/.venv/bin/zenith gateway --privacy-policy /opt/zenith/privacy.yaml --policy /opt/zenith/zenith.yaml --host 127.0.0.1 --port 8787
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

## Upgrading Between Versions

1. Review `CHANGELOG.md` for schema or CLI changes.
2. Archive and verify your existing `zenith_audit.jsonl`.
3. Upgrade the package (`pip install --upgrade "zenith-ai[all]"`).
4. Run `zenith doctor` against your existing `zenith.yaml` and `privacy.yaml`.
5. Re-sign policies with `zenith sign` if you edit them.

## Where Secrets Belong

- Store API keys and HMAC secrets (`ZENITH_UPSTREAM_API_KEY`, `ZENITH_SIGNING_KEY`, `ZENITH_AUDIT_KEY`, `ZENITH_APPROVAL_KEY`, `ZENITH_CONTEXT_SECRET`, `GEMINI_API_KEY`) in environment variables or a secret manager, never in `zenith.yaml` or `privacy.yaml`.
- Keep `.env` and `.zenith/keys/` out of version control (both are added to `.gitignore` by `zenith init`).
- Restrict `.zenith/keys/private.pem` to the service user (`chmod 600` on POSIX, `icacls` on Windows).

## Audit Log Rotation and Retention

Rotation is **off by default** (a single `zenith_audit.jsonl` file is used). To enable size-based rotation and segment retention:

- **Environment variables:** `ZENITH_AUDIT_MAX_BYTES=<bytes>` and optional `ZENITH_AUDIT_MAX_SEGMENTS=<count>`.
- **Policy YAML (`zenith.yaml`):** optional `audit_max_bytes` and `audit_max_segments` fields.

When the active log exceeds `max_bytes`, Zenith rotates it to `<stem>.seg000001.jsonl`, `<stem>.seg000002.jsonl`, etc., and continues the SHA-256 hash chain across segments (`prev_hash` of the first entry in the new segment equals the last `entry_hash` of the previous segment). `zenith audit-verify` and `zenith audit-export` verify and read across all retained segments in order.

> **Warning:** When `max_segments` is set, Zenith deletes only whole oldest segments and records a `retention` marker (`purged_count`, `retained_from_hash`, `first_retained_segment`) in `<log>.head`. Always set `ZENITH_AUDIT_KEY` so `<log>.head` is HMAC-protected; without `ZENITH_AUDIT_KEY`, someone with write access to `<log>.head` could forge a retention marker to hide deleted segments.
