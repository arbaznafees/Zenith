# Local Approval Queue

When an agent runs without an interactive terminal, configure `approval.mode: queue` in `zenith.yaml` to write pending `REQUIRE_APPROVAL` requests to disk and optionally notify an HTTPS webhook.

## Policy Configuration

```yaml
approval:
  mode: queue
  directory: .zenith/approvals
  timeout_seconds: 300
  notify_webhook: https://hooks.slack.com/services/T000/B000/XXXX
```

`ZENITH_SIGNING_KEY` or `ZENITH_AUDIT_KEY` must be set. If no signing key is configured, queue mode fails closed.

## Operator CLI

```bash
zenith approvals list
zenith approvals show <request_id>
zenith approvals approve <request_id> --reason "Verified invoice"
zenith approvals deny <request_id> --reason "Unexpected recipient"
```

## Security Properties and Limits

- Pending requests and decisions are HMAC-SHA256 signed and bound by `request_hash` and `id`.
- Decisions are single-use and expired requests cannot be approved.
- Webhooks require `https://`, follow zero redirects, enforce a 5-second timeout, retry once, and send only redacted argument summaries.
- **Compromised Host Limit:** Anyone who can write to the approvals directory and read the signing key can forge approvals. Queue mode is not a defense against a compromised host.
