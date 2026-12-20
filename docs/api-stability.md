# API Stability Policy

## Versioning Rule

- **Before `1.0.0`:** Minor versions (`0.x.0`) may change or remove **Experimental** items. **Stable** items are only changed or removed after a deprecation notice in `CHANGELOG.md` and at least one minor version of warning. **Internal** items may change in any release without notice.
- **Starting at `1.0.0`:** Semantic Versioning (`MAJOR.MINOR.PATCH`) applies to all **Stable** surfaces.

## Stability Classification

### Python API (`zenith.__all__` and submodules)

| Surface | Stability | Notes |
|---|---|---|
| `zenith_protect`, `TaskContext`, `get_current_context` | **Stable** | Core decorator and task boundary context |
| `PolicyLoader`, `PolicyEngine`, `ZenithPolicy`, `Decision`, `RiskLevel` | **Stable** | Policy loading and deterministic evaluation |
| `ZenithSecurityError`, `PolicyViolationError`, `ContextTamperedError`, `ContextMissingError`, `PolicyLoadError`, `PolicyTamperedError` | **Stable** | Public exception hierarchy |
| `AuditLogger`, `verify_audit_log`, `sign_policy`, `verify_policy_signature` | **Stable** | Signing and hash-chained audit ledger |
| `AutonomousThreatShield`, `TaintDetector`, `is_session_tainted`, `mark_session_tainted`, `clear_session_taint`, `VelocityCircuitBreaker`, `RateLimitConfig` | **Stable** | Built-in shields, taint helpers, and rate limits |
| `protect_langchain_tools`, `PolicyTracer` | **Experimental** | Optional framework integration and policy inference |
| `zenith.privacy` (`PrivacyPolicy`, `Protector`, `InMemoryVault`, `EncryptedFileVault`) | **Stable** | Local PII/secret protection and vaulting |
| `zenith.gateway` (`GatewayConfig`, `create_app`) | **Stable** | OpenAI-compatible HTTP gateway |
| `zenith.core.evaluator`, `zenith.core.split_secret`, `zenith.core.canary`, `zenith.core.errors`, `zenith.core.doctor` | **Internal** | Implementation modules; import at your own risk |

### CLI Commands and Main Flags

| Command & Main Flags | Stability |
|---|---|
| `zenith init [--template] [--dir] [--force] [--path (deprecated)]` | **Stable** |
| `zenith doctor [--policy] [--privacy-policy] [--json] [--check-upstream]` | **Stable** |
| `zenith test [--policy] [--tool] [--args] [--airgapped] [--require-signed]` | **Stable** |
| `zenith explain [--policy] [--tool] [--args]` | **Stable** |
| `zenith gateway [--privacy-policy] [--policy] [--host] [--port] [--mode]` | **Stable** |
| `zenith sign`, `zenith verify`, `zenith keygen` | **Stable** |
| `zenith audit-verify`, `zenith audit-export [--format] [--since] [--until] [--decision] [--tool] [--output] [--no-verify] [--force]` | **Stable** |
| `zenith monitor-report`, `zenith report`, `zenith approvals`, `zenith canary` | **Stable** |
| `zenith protect`, `zenith demo`, `zenith demo-privacy` | **Stable** |
| `zenith benchmark`, `zenith bench-fp`, `zenith bench-latency`, `zenith bench-gateway` | **Experimental** |
| `zenith trace` | **Experimental** |
| `zenith-mcp [--policy] [--require-signed] [--pin-file] [--allow-tools] [--deny-tools] [--mode] [--airgapped]` | **Stable** |
| `zenith-mcp --remote`, `--remote-header-env`, `--allow-insecure-localhost`, `--remote-timeout`, `--remote-max-bytes` | **Experimental** |
| Root flags: `--version` / `-V`, `--debug` | **Stable** |

### Policy YAML Schema (`zenith.yaml`)

- **Stable top-level fields:** `version`, `policy_id`, `default_action`, `tools`, `builtin_shields`, `audit_log`, `require_signed_policy`, `mode`, `airgapped`, `strict_taint_block`, `max_inspect_bytes`, `resolve_dns`, `approval`, `mcp`.

### Privacy Policy YAML Schema (`privacy.yaml`)

- **Stable top-level fields:** `default_action`, `entities`, `custom_terms`, `tasks`, `require_task`.
- **Experimental entity types:** `VOTER_ID`, `DRIVING_LICENCE`, `BANK_ACCOUNT` (added in `0.10.0`).

### Audit Log Record Format (`zenith_audit.jsonl`)

- **Stable fields:** `event_id`, `event_type`, `timestamp`, `decision`, `tool_name`, `category`, `metric_value`, `rule_id`, `policy_id`, `policy_sha256`, `reason`, `risk_level`, `latency_us`, `task_id`, `agent_id`, `user_id`, `args`, `metadata`, `mode`, `prev_hash`, `entry_hash` (plus optional `would_block`, `would_have`, `canary`, `mac`).

### Gateway Endpoints & Environment Variables

- **Stable endpoints:** `POST /v1/chat/completions`, `GET /metrics`, `GET /healthz`, `GET /readyz`.
- **Stable environment variables:** `ZENITH_MODE`, `ZENITH_UPSTREAM_URL`, `ZENITH_UPSTREAM_API_KEY`, `ZENITH_SIGNING_KEY`, `ZENITH_PUBLIC_KEY`, `ZENITH_AUDIT_KEY`, `ZENITH_APPROVAL_KEY`, `ZENITH_CONTEXT_SECRET`, `ZENITH_DEBUG`, `GEMINI_API_KEY`.

### Pin File Format (`--pin-file`)

- **Experimental:** JSON mapping of tool names to fingerprint/schema SHA-256 records. Legacy string-only pin entries are upgraded automatically on write.
