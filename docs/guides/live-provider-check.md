# Live Provider Check

`examples/check_provider.py` verifies non-streaming, buffered streaming, PII/Aadhaar protection, audit redaction, and tool calls against a running `zenith gateway`.

## Run Against OpenAI

```bash
export ZENITH_UPSTREAM_URL="https://api.openai.com/v1"
export ZENITH_UPSTREAM_API_KEY="sk-..."
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --host 127.0.0.1 --port 8787
```

In a second terminal:

```bash
export ZENITH_CHECK_BASE_URL="http://127.0.0.1:8787/v1"
export ZENITH_CHECK_MODEL="gpt-4o-mini"
export ZENITH_CHECK_API_KEY="local-gateway-key"
python examples/check_provider.py
```

## Run Against Ollama

```bash
export ZENITH_UPSTREAM_URL="http://127.0.0.1:11434/v1"
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --host 127.0.0.1 --port 8787
```

```bash
export ZENITH_CHECK_BASE_URL="http://127.0.0.1:8787/v1"
export ZENITH_CHECK_MODEL="llama3.1"
python examples/check_provider.py
```

## Recording Results

Paste the `PASS` / `SKIPPED` lines (never any API keys) into an issue or PR when reporting provider compatibility. Until live runs are recorded, `docs/compatibility.md` marks external providers as `untested`.
