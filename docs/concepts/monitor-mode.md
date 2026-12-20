# Monitor Mode and Rollout

Use monitor mode to observe how a policy behaves on real traffic before blocking calls.

## Mode Precedence

`explicit argument / CLI --mode` > `ZENITH_MODE` env var > `policy.mode` > `enforce`.

Invalid mode values fail closed to `enforce` and log a warning.

## Safe Rollout Workflow

1. **Initialize a signed policy:**
   ```bash
   zenith init --template finance --dir .
   ```
   Available templates: `finance`, `support`, `devops`, `minimal`.
2. **Enable monitor mode:**
   ```bash
   set ZENITH_MODE=monitor   # POSIX: export ZENITH_MODE=monitor
   ```
   `PolicyEngine` logs violations with `mode="monitor"` and `would_block=true` while returning `ALLOW` (`enforced=False`) without prompting. Privacy `Protector` and `zenith gateway` input protection always enforce so raw PII/secrets are never sent upstream.
3. **Review would-be-blocked decisions:**
   ```bash
   zenith monitor-report zenith_audit.jsonl
   ```
4. **Switch to enforce mode:**
   ```bash
   set ZENITH_MODE=enforce
   ```
