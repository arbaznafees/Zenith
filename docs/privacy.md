# Zenith Privacy Plane (`zenith.privacy` & `zenith.gateway`)

## Trust Boundary
Zenith's privacy gateway runs **inside your own infrastructure** (process or VPC) in front of external LLM providers:

1. Outbound prompts, assistant tool-call arguments, and `tool` role results are inspected and transformed locally before leaving your process.
2. External LLM providers only ever see tokenised (`[EMAIL_1]`), redacted (`[REDACTED:PAN]`), masked (`*********3210`), or generalised text.
3. If any entity has action `block` (such as `AADHAAR` or `API_SECRET`), `protect()` returns `decision="BLOCK"`, `text=""`, and the gateway returns **HTTP 403** without calling the upstream provider.
4. Streaming (`stream: true`) is rejected with **HTTP 400** because streaming responses cannot be inspected before delivery.
5. `restore()` is **deny-by-default**: tokens are only restored when `entity in allow`, `tenant` matches, `purpose` matches, and the vault TTL has not expired. Every restore attempt is audited without raw values.

## Risk Score Formula
`Protector` computes a heuristic risk score (`0–100`) per call:

| Entity | Weight |
|---|---|
| `EMAIL`, `PHONE`, `PERSON` | +10 |
| `UPI_ID`, `IFSC` | +15 |
| `PAN`, `GSTIN` | +25 |
| `CREDIT_CARD` | +30 |
| `AADHAAR` | +40 |
| `API_SECRET` | +50 |

- Weights are summed across detected findings and capped at `100`.
- A `BLOCK` decision, a failed output verification (`verification="failed"`), or an invented/unknown token in model output (`TOKEN_SPOOF`) forces the score to at least `80`.
- **Bands:** `LOW` (`< 20`), `MEDIUM` (`20–59`), `HIGH` (`>= 60`).
- **Disclaimer:** This score is a deterministic heuristic for triage and policy visibility, not a certified privacy rating or breach probability.

## Honest Limitations (What Is NOT Covered)
- **Tokenisation is pseudonymisation, not anonymisation:** Restorable tokens remain linked to original values in the vault; `InMemoryVault` holds plaintext in process memory.
- **Contextual re-identification:** Indirect clues (e.g., unique job titles + dates + locations) may still identify individuals even after direct PII is masked.
- **Free-text secrets matching no detector:** Proprietary formats or custom terms not listed in `custom_terms` or built-in patterns will not be caught without a domain detector (such as optional `PresidioDetector`).
- **No compliance certification claim:** Zenith provides technical controls to support privacy engineering, not legal or regulatory certification (GDPR/DPDP/HIPAA/SOC 2).
