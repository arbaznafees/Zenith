# Policies and Rules

Zenith policies are defined in `zenith.yaml` and validated by Pydantic v2 (`ZenithPolicy`).

## Fail-Closed Defaults

- `default_action: "BLOCK"` rejects any unlisted tool.
- Any syntax error, missing attribute, or runtime error in a Tier 1 rule condition evaluates to `BLOCK`.
- `require_signed` / `ZENITH_REQUIRE_SIGNED_POLICY=1` (or the presence of a `.sig` file next to `zenith.yaml`) enforces Ed25519 or HMAC-SHA256 signature verification before YAML parsing.

## Safe AST Evaluator and Helpers

Tier 1 conditions are evaluated in a restricted Python AST subset (`SafeASTEvaluator`) with no dunder access, no imports, and an allow-listed set of built-in helpers:

- `sql_is_single_select(query)`
- `email_domains_all_in(value, allowed_domains, allow_subdomains=False)`
- `is_finite_number(x)` and `non_negative(x)`
- `contains_pii(text)`, `is_safe_path(path)`, `is_public_url(url)`, `matches(pattern, text)`

## Built-In Shields

When `builtin_shields: true` (default), `AutonomousThreatShield` inspects arguments recursively before custom rules run for DLP secrets, SSRF targets, path traversal, shell/SQL injection, obfuscated payloads (Base64, Base32, Base64url, Hex, escapes, HTML entities, percent-encoding), and per-session split secrets.
