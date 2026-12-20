# Use the Gateway with the OpenAI SDK

Start the Zenith gateway locally:

```bash
export ZENITH_UPSTREAM_URL="https://api.openai.com/v1"
export ZENITH_UPSTREAM_API_KEY="sk-..."
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --host 127.0.0.1 --port 8787
```

Point the OpenAI Python SDK at `base_url="http://127.0.0.1:8787/v1"` (untested against a live OpenAI API key):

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

Before forwarding to `ZENITH_UPSTREAM_URL`, Zenith tokenises/masks PII, blocks `AADHAAR` or `API_SECRET` inputs with HTTP `403`, strips non-allow-listed top-level keys (`user`, `metadata`, etc.), and gates any model-proposed `tool_calls` with `PolicyEngine`.

See `examples/gateway_openai_sdk.py` for the standalone script.
