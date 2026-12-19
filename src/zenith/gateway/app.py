"""OpenAI-compatible Privacy & Action Firewall Gateway (`zenith.gateway`).

Security properties enforced:
- Streaming (`stream: true`) is rejected (HTTP 400) so responses are never forwarded uninspected.
- Every outbound message (user, system, assistant tool_calls, tool results) is protected before egress.
- Blocked inputs return HTTP 403 with entity types only and never reach the upstream provider.
- Upstream is called at most once; failures return HTTP 502 without retries or raw fallback.
- Model-proposed `tool_calls` are gated through `PolicyEngine` before reaching the caller.
"""

import copy
import inspect
import json
import os
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Union

from zenith.core.engine import PolicyEngine
from zenith.core.types import Decision
from zenith.privacy.protector import Protector, ProtectResult

UpstreamCallable = Callable[[Dict[str, Any]], Union[Dict[str, Any], Awaitable[Dict[str, Any]]]]


@dataclass
class GatewayConfig:
    """Configuration for the Zenith OpenAI-compatible gateway."""

    restore_entities: Sequence[str] = field(default_factory=list)
    restore_actor: Optional[str] = None
    restore_purpose: str = "default"
    task: Optional[str] = None


def _default_upstream_factory() -> UpstreamCallable:
    async def _call_upstream(payload: Dict[str, Any]) -> Dict[str, Any]:
        import httpx

        base_url = os.environ.get("ZENITH_UPSTREAM_URL", "https://api.openai.com/v1").rstrip("/")
        api_key = os.environ.get("ZENITH_UPSTREAM_API_KEY", "")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(f"{base_url}/chat/completions", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, dict):
                raise ValueError("Upstream response must be a JSON object.")
            return data

    return _call_upstream


def create_app(
    protector: Protector,
    engine: PolicyEngine,
    upstream: Optional[UpstreamCallable] = None,
    config: Optional[GatewayConfig] = None,
) -> Any:
    """Create a FastAPI application enforcing privacy protection and tool-call policy gating."""
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import JSONResponse
    except ImportError as e:
        raise ImportError(
            "zenith.gateway requires 'fastapi' and 'httpx'. Install with: pip install zenith-ai[gateway]"
        ) from e

    cfg = config or GatewayConfig()
    upstream_fn: UpstreamCallable = upstream if upstream is not None else _default_upstream_factory()
    app = FastAPI(title="Zenith Privacy & Action Gateway", version="0.4.0")

    def _merge_findings(counts: Dict[str, int], res: ProtectResult, max_risk: List[Any]) -> None:
        for f in res.findings:
            counts[f.entity] = counts.get(f.entity, 0) + 1
        if res.risk.score >= max_risk[0]:
            max_risk[0] = res.risk.score
            max_risk[1] = res.risk.band
            max_risk[2] = list(res.risk.factors)

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        request_id = uuid.uuid4().hex
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": {"message": "Invalid JSON body."}})

        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"error": {"message": "Request body must be a JSON object."}})

        if body.get("stream") is True:
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "message": "Streaming is disabled because it bypasses response inspection.",
                        "code": "streaming_unsupported",
                    }
                },
            )

        sanitized_body = copy.deepcopy(body)
        messages = sanitized_body.get("messages")
        if not isinstance(messages, list):
            return JSONResponse(status_code=400, content={"error": {"message": "'messages' must be a list."}})

        finding_counts: Dict[str, int] = {}
        max_risk: List[Any] = [0, "LOW", []]
        blocked_entities: set[str] = set()

        def _protect_str(val: str, purpose: str) -> Optional[str]:
            res = protector.protect(val, task=cfg.task, purpose=purpose)
            _merge_findings(finding_counts, res, max_risk)
            if res.decision == "BLOCK":
                for f in res.findings:
                    blocked_entities.add(f.entity)
                return None
            return res.text

        # Protect every message before forwarding
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            purpose = "tool_result" if msg.get("role") == "tool" else cfg.restore_purpose
            content = msg.get("content")
            if isinstance(content, str):
                protected = _protect_str(content, purpose)
                if protected is None:
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": {
                                "message": "Request blocked by Zenith privacy policy.",
                                "blocked_entities": sorted(blocked_entities),
                            }
                        },
                    )
                msg["content"] = protected
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        protected = _protect_str(part["text"], purpose)
                        if protected is None:
                            return JSONResponse(
                                status_code=403,
                                content={
                                    "error": {
                                        "message": "Request blocked by Zenith privacy policy.",
                                        "blocked_entities": sorted(blocked_entities),
                                    }
                                },
                            )
                        part["text"] = protected

            tool_calls_in = msg.get("tool_calls")
            if isinstance(tool_calls_in, list):
                for tc in tool_calls_in:
                    if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                        fn = tc["function"]
                        if isinstance(fn.get("arguments"), str):
                            protected_args = _protect_str(fn["arguments"], purpose)
                            if protected_args is None:
                                return JSONResponse(
                                    status_code=403,
                                    content={
                                        "error": {
                                            "message": "Request blocked by Zenith privacy policy.",
                                            "blocked_entities": sorted(blocked_entities),
                                        }
                                    },
                                )
                            fn["arguments"] = protected_args

        # Call upstream exactly once; never retry or leak request data on error
        try:
            upstream_resp = upstream_fn(sanitized_body)
            if inspect.isawaitable(upstream_resp):
                upstream_resp = await upstream_resp
            if not isinstance(upstream_resp, dict):
                return JSONResponse(
                    status_code=502,
                    content={"error": {"message": "Upstream returned an invalid response."}},
                )
        except Exception:
            return JSONResponse(
                status_code=502,
                content={"error": {"message": "Upstream provider error."}},
            )

        out_resp = copy.deepcopy(upstream_resp)
        blocked_tool_calls: List[str] = []

        choices = out_resp.get("choices")
        if isinstance(choices, list):
            for choice in choices:
                if not isinstance(choice, dict):
                    continue
                c_msg = choice.get("message")
                if not isinstance(c_msg, dict):
                    continue

                # Inspect response content
                c_content = c_msg.get("content")
                if isinstance(c_content, str):
                    resp_res = protector.inspect_response(c_content, task=cfg.task)
                    _merge_findings(finding_counts, resp_res, max_risk)
                    if resp_res.decision == "BLOCK":
                        return JSONResponse(
                            status_code=403,
                            content={
                                "error": {
                                    "message": "Upstream response blocked by Zenith privacy policy.",
                                    "blocked_entities": sorted({f.entity for f in resp_res.findings}),
                                }
                            },
                        )
                    final_text = resp_res.text
                    if cfg.restore_entities and cfg.restore_actor:
                        final_text = protector.restore(
                            final_text,
                            actor=cfg.restore_actor,
                            purpose=cfg.restore_purpose,
                            allow=cfg.restore_entities,
                        )
                    c_msg["content"] = final_text

                # Gate model-proposed tool calls via PolicyEngine
                tc_list = c_msg.get("tool_calls")
                if isinstance(tc_list, list):
                    kept_calls: List[Dict[str, Any]] = []
                    for tc in tc_list:
                        if not isinstance(tc, dict) or not isinstance(tc.get("function"), dict):
                            continue
                        fn = tc["function"]
                        tool_name = str(fn.get("name", ""))
                        raw_args_str = fn.get("arguments", "{}")
                        if not isinstance(raw_args_str, str):
                            blocked_tool_calls.append(tool_name or "unknown")
                            continue
                        try:
                            parsed_args = json.loads(raw_args_str)
                            if not isinstance(parsed_args, dict):
                                blocked_tool_calls.append(tool_name)
                                continue
                        except Exception:
                            blocked_tool_calls.append(tool_name)
                            continue

                        eval_res = engine.evaluate(tool_name=tool_name, args=parsed_args)
                        if eval_res.decision == Decision.ALLOW:
                            kept_calls.append(tc)  # Preserves original arguments byte-for-byte
                        else:
                            if eval_res.decision == Decision.REQUIRE_APPROVAL:
                                engine.finalize(eval_res, approved=False)
                            blocked_tool_calls.append(tool_name)

                    c_msg["tool_calls"] = kept_calls
                    if not kept_calls and tc_list:
                        choice["finish_reason"] = "stop"

        out_resp["zenith"] = {
            "request_id": request_id,
            "blocked_tool_calls": blocked_tool_calls,
            "findings": finding_counts,
            "risk": {
                "score": max_risk[0],
                "band": max_risk[1],
                "factors": max_risk[2],
            },
        }
        return JSONResponse(status_code=200, content=out_resp)

    return app
