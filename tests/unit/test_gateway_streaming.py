"""Tests for buffered OpenAI-compatible SSE streaming in zenith.gateway."""

import json
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

from zenith.core.engine import PolicyEngine
from zenith.gateway.app import GatewayConfig, create_app
from zenith.policies.loader import PolicyLoader
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector

PRIVACY_POLICY = {
    "default_action": "tokenise",
    "entities": {
        "EMAIL": "tokenise",
        "AADHAAR": "block",
        "API_SECRET": "block",
    },
}

VALID_AADHAAR = "234567890124"


def _make_app(tmp_path, upstream, tools=None, restore_entities=()):
    prot = Protector(
        PrivacyPolicy.from_dict(PRIVACY_POLICY),
        vault=InMemoryVault(),
        tenant="t1",
    )
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "gw-stream",
            "default_action": "BLOCK",
            "audit_log": str(tmp_path / "audit.jsonl"),
            "tools": tools or {},
        }
    )
    cfg = GatewayConfig(
        restore_entities=list(restore_entities),
        restore_actor="assistant" if restore_entities else None,
        restore_purpose="default",
    )
    return create_app(prot, PolicyEngine(pol), upstream=upstream, config=cfg)


def _parse_sse(raw_text: str) -> List[Any]:
    events: List[Any] = []
    for block in raw_text.split("\n\n"):
        block = block.strip()
        if not block:
            continue
        assert block.startswith("data: "), f"Invalid SSE frame: {block!r}"
        payload = block[len("data: ") :]
        if payload == "[DONE]":
            events.append("[DONE]")
        else:
            events.append(json.loads(payload))
    return events


def test_stream_content_reassembles_to_same_text_as_non_stream(tmp_path):
    text = "Hello world! This is a buffered streaming response with multiple chunks."
    seen_reqs: List[Dict[str, Any]] = []

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        seen_reqs.append(req)
        return {
            "id": "chatcmpl-123",
            "object": "chat.completion",
            "created": 1700000000,
            "model": req.get("model", "gpt-4o-mini"),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 5, "completion_tokens": 12, "total_tokens": 17},
        }

    client = TestClient(_make_app(tmp_path, upstream))
    non_stream = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "stream": False},
    )
    assert non_stream.status_code == 200

    stream_resp = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "stream": True},
    )
    assert stream_resp.status_code == 200
    assert stream_resp.headers["content-type"].startswith("text/event-stream")
    assert seen_reqs[1].get("stream") in (False, None)

    events = _parse_sse(stream_resp.text)
    assert events[-1] == "[DONE]"
    chunks = [e for e in events[:-1]]
    reassembled = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks if c["choices"])
    assert reassembled == non_stream.json()["choices"][0]["message"]["content"]


def test_stream_blocked_response_returns_error_with_zero_chunks(tmp_path):
    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": "chatcmpl-blk",
            "model": "gpt-4o-mini",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": f"Aadhaar {VALID_AADHAAR}"},
                    "finish_reason": "stop",
                }
            ],
        }

    client = TestClient(_make_app(tmp_path, upstream))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "stream": True},
    )
    assert resp.status_code == 403
    assert "data:" not in resp.text
    assert VALID_AADHAAR not in resp.text
    assert "AADHAAR" in resp.json()["error"]["blocked_entities"]


def test_stream_blocked_tool_call_is_filtered(tmp_path):
    tools = {
        "safe_tool": {"tier1": {"rules": [{"id": "allow-safe", "condition": "True", "action": "ALLOW"}]}},
    }

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": "chatcmpl-tc",
            "model": "gpt-4o-mini",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {"id": "call_1", "type": "function", "function": {"name": "drop_db", "arguments": "{}"}}
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
        }

    client = TestClient(_make_app(tmp_path, upstream, tools=tools))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "stream": True},
    )
    assert resp.status_code == 200
    events = _parse_sse(resp.text)
    chunks = events[:-1]
    assert not any(c["choices"][0]["delta"].get("tool_calls") for c in chunks if c["choices"])
    assert chunks[-1]["choices"][0]["finish_reason"] == "stop"


def test_stream_token_restore_works_in_streamed_content(tmp_path):
    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        user_msg = req["messages"][0]["content"]
        return {
            "id": "chatcmpl-rest",
            "model": "gpt-4o-mini",
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": f"Echo {user_msg}"}, "finish_reason": "stop"}
            ],
        }

    client = TestClient(_make_app(tmp_path, upstream, restore_entities=("EMAIL",)))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "alice@example.com"}], "stream": True},
    )
    assert resp.status_code == 200
    events = _parse_sse(resp.text)
    reassembled = "".join(
        c["choices"][0]["delta"].get("content", "") for c in events[:-1] if c["choices"]
    )
    assert reassembled == "Echo alice@example.com"


def test_stream_tool_calls_chunk_reassembles_valid_json_arguments(tmp_path):
    tools = {
        "search_docs": {"tier1": {"rules": [{"id": "allow-search", "condition": "True", "action": "ALLOW"}]}},
    }

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": "chatcmpl-tc-ok",
            "model": "gpt-4o-mini",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_abc",
                                "type": "function",
                                "function": {"name": "search_docs", "arguments": '{"query": "zenith"}'},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
        }

    client = TestClient(_make_app(tmp_path, upstream, tools=tools))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "stream": True},
    )
    assert resp.status_code == 200
    events = _parse_sse(resp.text)
    chunks = events[:-1]
    arg_parts = []
    seen_name = None
    for c in chunks:
        if not c["choices"]:
            continue
        tcs = c["choices"][0]["delta"].get("tool_calls") or []
        for tc in tcs:
            fn = tc.get("function", {})
            if fn.get("name"):
                seen_name = fn["name"]
            if fn.get("arguments"):
                arg_parts.append(fn["arguments"])
    assert seen_name == "search_docs"
    assert json.loads("".join(arg_parts)) == {"query": "zenith"}


def test_stream_sse_framing_and_stream_options_usage(tmp_path):
    seen: List[Dict[str, Any]] = []

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        seen.append(req)
        return {
            "id": "chatcmpl-u",
            "model": "gpt-4o-mini",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
        }

    client = TestClient(_make_app(tmp_path, upstream))
    resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "hi"}],
            "stream": True,
            "stream_options": {"include_usage": True},
        },
    )
    assert resp.status_code == 200
    assert "stream_options" not in seen[0]
    events = _parse_sse(resp.text)
    assert events[-1] == "[DONE]"
    assert events[-2]["usage"] == {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}
    assert events[0]["object"] == "chat.completion.chunk"
    assert events[0]["choices"][0]["delta"].get("role") == "assistant"


def test_stream_client_disconnect_mid_stream_does_not_crash(tmp_path):
    long_text = "word " * 200

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": "chatcmpl-disc",
            "model": "gpt-4o-mini",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": long_text}, "finish_reason": "stop"}],
        }

    client = TestClient(_make_app(tmp_path, upstream))
    with client.stream(
        "POST",
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "stream": True},
    ) as resp:
        assert resp.status_code == 200
        it = resp.iter_lines()
        first = next(it)
        assert first.startswith("data: ")
    # Subsequent request still succeeds cleanly
    follow = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "stream": False},
    )
    assert follow.status_code == 200


def test_non_stream_behavior_unchanged(tmp_path):
    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": "chatcmpl-ns",
            "model": "gpt-4o-mini",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "plain"}, "finish_reason": "stop"}],
        }

    client = TestClient(_make_app(tmp_path, upstream))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["choices"][0]["message"]["content"] == "plain"
    assert "zenith" in body


def test_optional_openai_sdk_streaming_and_non_streaming(tmp_path):
    import asyncio

    openai = pytest.importorskip("openai")
    import httpx

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": "chatcmpl-sdk",
            "object": "chat.completion",
            "created": 1700000000,
            "model": req.get("model", "gpt-4o-mini"),
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": "hello sdk"}, "finish_reason": "stop"}
            ],
        }

    app = _make_app(tmp_path, upstream)

    async def _run() -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as http_client:
            client = openai.AsyncOpenAI(base_url="http://testserver/v1", api_key="test", http_client=http_client)
            ns = await client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": "hi"}],
                stream=False,
            )
            assert ns.choices[0].message.content == "hello sdk"

            st = await client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": "hi"}],
                stream=True,
            )
            parts: List[str] = []
            async for chunk in st:
                if chunk.choices and chunk.choices[0].delta.content:
                    parts.append(chunk.choices[0].delta.content)
            assert "".join(parts) == "hello sdk"

    asyncio.run(_run())
