# Install

Zenith requires Python 3.10 or newer.

## Base Package

```bash
pip install zenith-ai
```

## Optional Extras

| Extra | Dependencies | Use Case |
|---|---|---|
| `crypto` | `cryptography` | Ed25519 policy signing (`zenith init`, `zenith keygen`) and `EncryptedFileVault` |
| `gateway` | `fastapi`, `httpx`, `uvicorn` | OpenAI-compatible HTTP gateway (`zenith gateway`) |
| `semantic` | `google-genai` | Optional Tier 2 Gemini semantic verification |
| `privacy` | `presidio-analyzer`, `presidio-anonymizer` | Optional NER-based PII detection |
| `docs` | `mkdocs`, `mkdocs-material` | Local documentation site build |
| `all` | All runtime extras (`semantic`, `crypto`, `gateway`, `privacy`) | Full local runtime installation |

```bash
pip install "zenith-ai[crypto,gateway]"
```

For local development from source:

```bash
pip install -e ".[dev,gateway,crypto,docs]"
```

## Docker

```bash
docker build -t zenith-ai:local .
docker run --rm -p 127.0.0.1:8787:8787 \
  -v "$(pwd)/zenith.yaml:/config/zenith.yaml:ro" \
  -v "$(pwd)/privacy.yaml:/config/privacy.yaml:ro" \
  zenith-ai:local
```
