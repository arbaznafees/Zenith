# Zenith Privacy Plane (`zenith.privacy` & `zenith.gateway`)

## Trust Boundary
Zenith's privacy gateway runs **inside your own infrastructure** (process or VPC) in front of external LLM providers:

1. Outbound prompts, assistant tool-call arguments, and `tool` role results are inspected and transformed locally before leaving your process.
2. External LLM providers only ever see tokenised (`[EMAIL_1]`), redacted (`[REDACTED:PAN]`), masked (`*********3210`), or generalised text.
3. If any entity has action `block` (such as `AADHAAR` or `API_SECRET`), `protect()` returns `decision="BLOCK"`, `text=""`, and the gateway returns **HTTP 403** without calling the upstream provider.
4. Streaming (`stream: true`) is buffered: upstream is called with `stream: false`, the full response is inspected and gated, and OpenAI-compatible SSE chunks are emitted only after checks pass.
5. `restore()` is **deny-by-default**: tokens are only restored when `entity in allow`, `tenant` matches, `purpose` matches, and the vault TTL has not expired. Every restore attempt is audited without raw values.

## Built-in Indian ID Detectors

In addition to checksum-verified `AADHAAR` (Verhoeff), `GSTIN` (mod-36), and `PAN` (valid 4th holder letter), `zenith.privacy` includes three detectors for formats that **have no public checksum**:

| Entity | Format | Context / Matching Rule |
|---|---|---|
| `VOTER_ID` | 3 letters + 7 digits (e.g., `ABC1234567`, optional space/hyphen) | Requires keyword (`voter id`, `epic`, `elector`, `election id`, `voter card`) within `60` characters (`context_window`). |
| `DRIVING_LICENCE` | State code (2 letters) + RTO (2 digits) + year (`19xx`/`20xx`) + serial (6–7 digits) | Matches on strong Sarathi format (valid Indian state/UT prefix + 7-digit serial) or with keyword (`driving licence`, `dl no`, `rto`) within `60` characters. |
| `BANK_ACCOUNT` | 9–18 digits (no public checksum) | Requires keyword (`account`, `a/c`, `acct`, `bank account`) within `60` characters; confidence increases when an `IFSC` code appears within `160` characters. |

## Card Number Detection

Luhn-verified `CREDIT_CARD` detection covers major payment card IIN prefixes and lengths: Visa (13, 16, 19 digits), Mastercard (`51–55`, `2221–2720`, 16 digits), American Express (`34`, `37`, 15 digits), Discover (`6011`, `644–649`, `65`, 16–19 digits), Diners Club (`300–305`, `3095`, `36`, `38`, `39`, 14–19 digits), JCB (`3528–3589`, 16–19 digits), UnionPay (`62`, 16–19 digits), Maestro (`5018`, `5020`, `5038`, `5893`, `6304`, `6759`, `6761–6763`, 12–19 digits), and RuPay (`60`, `65`, `81`, `82`, `508`, 16 digits). Restricting to known card IINs avoids false positives on epoch timestamps and build IDs; unknown or newly issued IIN ranges outside these prefixes are not detected.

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
