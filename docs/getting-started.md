# Getting Started (5-Minute Path)

This guide takes you from a fresh Python environment to a running Zenith gateway protecting OpenAI-compatible requests and writing hash-chained audit records.

## 1. Install Zenith

```bash
pip install "zenith-ai[all]"
```

## 2. Initialize Policy, Privacy Config, and Keys

```bash
zenith init --template support
```

This creates `zenith.yaml`, `zenith.yaml.sig`, `privacy.yaml`, `.env.example`, and an Ed25519 keypair under `.zenith/keys/` (and adds `.zenith/keys/` and `.env` to `.gitignore`).

## 3. Verify Your Environment

```bash
zenith doctor
```

Confirm all checks report `PASS` (or `WARN` if optional settings such as `ZENITH_UPSTREAM_API_KEY` are not yet set).

## 4. Start the Gateway

Set your upstream URL and API key, then start `zenith gateway`:

```bash
export ZENITH_UPSTREAM_URL="https://api.openai.com/v1"
export ZENITH_UPSTREAM_API_KEY="sk-..."
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --host 127.0.0.1 --port 8787
```

On Windows PowerShell:

```powershell
$env:ZENITH_UPSTREAM_URL = "https://api.openai.com/v1"
$env:ZENITH_UPSTREAM_API_KEY = "sk-..."
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --host 127.0.0.1 --port 8787
```

For local testing without an external LLM key, point `ZENITH_UPSTREAM_URL` at a local mock server (see `examples/gateway_openai_sdk.py`).

## 5. Point Your OpenAI Client at Zenith

Change only `base_url`:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8787/v1",
    api_key="local-gateway-key",
)

resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Email aarav@example.com about order #42"}],
)
print(resp.choices[0].message.content)
```

Both `stream=False` and `stream=True` are supported. Streaming is buffered: Zenith inspects the full upstream response before emitting OpenAI-compatible SSE chunks, so time-to-first-token equals full generation time.

## 6. Inspect the Audit Log

Verify the cryptographic hash chain of `zenith_audit.jsonl`:

```bash
zenith audit-verify --log zenith_audit.jsonl
```

When tool calls are evaluated, each decision (`ALLOW`, `BLOCK`, or `REQUIRE_APPROVAL`) is appended to `zenith_audit.jsonl` with its `prev_hash`, `entry_hash`, rule ID, and redacted arguments.
