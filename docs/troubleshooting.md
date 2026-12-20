# Troubleshooting

Every expected first-run CLI error prints a short `Error:` cause and `Fix:` instruction without a Python traceback. Pass `--debug` or set `ZENITH_DEBUG=1` to inspect the full traceback. Secret environment variables are redacted from error output.

## Common Errors

### Missing optional dependency
- **Cause:** A command requires an optional extra that is not installed (for example `fastapi`/`uvicorn` for `zenith gateway` or `cryptography` for Ed25519 signing).
- **Fix:** Install the extra shown in the error message, such as `pip install "zenith-ai[gateway]"` or `pip install "zenith-ai[crypto]"`.

### Policy file not found
- **Cause:** `zenith.yaml` (or the `--policy` path) does not exist.
- **Fix:** Run `zenith init` to generate `zenith.yaml`, `privacy.yaml`, and `.env.example`, or pass `--policy <path>`.

### Policy signature is missing
- **Cause:** `require_signed_policy: true` (or `--require-signed`) is enabled, but `zenith.yaml.sig` does not exist.
- **Fix:** Run `zenith sign --policy zenith.yaml` or re-run `zenith init`.

### Policy signature verification failed (wrong key)
- **Cause:** The policy file was modified after signing, or `ZENITH_SIGNING_KEY` / `.zenith/keys/public.pem` does not match the key used to sign it.
- **Fix:** Verify `ZENITH_SIGNING_KEY` or `.zenith/keys/public.pem`, or re-sign with `zenith sign --policy zenith.yaml`.

### Invalid YAML syntax
- **Cause:** Malformed YAML indentation, colons, or quotes in `zenith.yaml` or `privacy.yaml`.
- **Fix:** Fix the YAML syntax error at the reported line and run `zenith doctor`.

### Unknown or misspelled field in policy configuration
- **Cause:** `zenith.yaml` contains an unrecognized field (`extra_forbidden`).
- **Fix:** Run `zenith doctor` to get spelling suggestions for the nearest valid field name.

### Network port is already in use
- **Cause:** Another process is already listening on `--port` (default `8787`).
- **Fix:** Stop the conflicting process or start the gateway with `--port <other_port>`.

### Missing upstream URL or API key
- **Cause:** `ZENITH_UPSTREAM_URL` is invalid or `ZENITH_UPSTREAM_API_KEY` is unset for a non-localhost upstream.
- **Fix:** Set `ZENITH_UPSTREAM_URL` and `ZENITH_UPSTREAM_API_KEY` in your environment or `.env` file.

### Audit log path is not writable
- **Cause:** The directory for `audit_log` cannot be created or written by the current user.
- **Fix:** Fix directory permissions or set `audit_log` in `zenith.yaml` to a writable path.

### Invalid `ZENITH_MODE`
- **Cause:** `ZENITH_MODE` is set to a value other than `enforce` or `monitor`.
- **Fix:** Set `ZENITH_MODE=enforce` or `ZENITH_MODE=monitor`.
