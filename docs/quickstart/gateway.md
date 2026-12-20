# Quickstart: OpenAI-Compatible Gateway

`zenith gateway` runs a local FastAPI proxy in front of an OpenAI-compatible `/v1/chat/completions` upstream.

```bash
zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml --host 127.0.0.1 --port 8787
```

- Outbound user messages, `messages[].name`, `tool_calls`, `tools[].function.description`, `tools[].function.parameters`, `stop`, `tool_choice`, and `response_format` strings are protected locally before reaching upstream.
- Blocked entities (such as `AADHAAR` or `API_SECRET`) return HTTP `403` without calling upstream.
- Streaming (`stream: true`) is buffered: Zenith calls upstream with `stream: false`, inspects and gates the full response before sending anything, and then emits OpenAI-compatible SSE chunks (`stream_options.include_usage` supported). Because the full response is buffered first, time-to-first-token equals full generation time; this is the price of inspecting before release.
- Model-proposed `tool_calls` are evaluated through `PolicyEngine` (with optional `restore_entities` applied before evaluation).
- By default, `zenith gateway` binds to `127.0.0.1`. For non-localhost deployments, configure `GatewayConfig(api_keys=[...])` to enforce Bearer token authentication.
