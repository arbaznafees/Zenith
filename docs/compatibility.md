# Provider Compatibility

`zenith gateway` speaks the OpenAI `/v1/chat/completions` JSON and SSE schema (both `stream: false` and buffered `stream: true`).

## Upstream Providers

| Provider | Endpoint Style | Status | Notes |
|---|---|---|---|
| Local mock OpenAI server | `/v1/chat/completions` | **tested** | Verified in unit tests, `zenith bench-gateway`, and fresh-venv `openai` SDK checks |
| OpenAI (`api.openai.com/v1`) | `/v1/chat/completions` | expected to work, **untested** | Set `ZENITH_UPSTREAM_URL=https://api.openai.com/v1` and `ZENITH_UPSTREAM_API_KEY` |
| Azure OpenAI | OpenAI-compatible `/chat/completions` | expected to work, **untested** | Point `ZENITH_UPSTREAM_URL` at your deployment base URL |
| Ollama (`/v1`) | OpenAI-compatible `/v1/chat/completions` | expected to work, **untested** | Localhost HTTP (`http://127.0.0.1:11434/v1`) does not require an upstream API key |
| vLLM | OpenAI-compatible `/v1/chat/completions` | expected to work, **untested** | Set `ZENITH_UPSTREAM_URL` to your vLLM `/v1` endpoint |
| OpenRouter | OpenAI-compatible `/v1/chat/completions` | expected to work, **untested** | Set `ZENITH_UPSTREAM_URL=https://openrouter.ai/api/v1` and `ZENITH_UPSTREAM_API_KEY` |

## Unsupported Formats

- **Anthropic native `/v1/messages`:** Not supported by `zenith gateway`. The gateway expects OpenAI-style `messages`, `choices`, and `tool_calls` payloads.
