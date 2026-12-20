"""OpenAI-compatible Privacy & Action Firewall Gateway (`zenith.gateway`).

Security properties enforced:
- Streaming (`stream: true`) is rejected (HTTP 400) so responses are never forwarded uninspected.
- Every outbound message (user, system, assistant tool_calls, tool results) is protected before egress.
- Blocked inputs return HTTP 403 with entity types only and never reach the upstream provider.
- Upstream is called at most once; failures return HTTP 502 without retries or raw fallback.
- Model-proposed `tool_calls` are gated through `PolicyEngine` before reaching the caller.
"""

import copy
import hmac
import inspect
import json
import logging
import os
import urllib.parse
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple, Union

from zenith.core.engine import PolicyEngine
from zenith.core.metrics import MetricsRegistry, render_prometheus_metrics
from zenith.core.types import Decision
from zenith.privacy.protector import Protector, ProtectResult

UpstreamCallable = Callable[[Dict[str, Any]], Union[Dict[str, Any], Awaitable[Dict[str, Any]]]]

ALLOWED_UPSTREAM_KEYS: Tuple[str, ...] = (
    "model",
    "messages",
    "temperature",
    "top_p",
    "max_tokens",
    "max_completion_tokens",
    "n",
    "stop",
    "seed",
    "tools",
    "tool_choice",
    "response_format",
    "presence_penalty",
    "frequency_penalty",
)


SCALAR_NUMERIC_KEYS: Tuple[str, ...] = (
    "temperature",
    "top_p",
    "max_tokens",
    "max_completion_tokens",
    "n",
    "seed",
    "presence_penalty",
    "frequency_penalty",
)

logger = logging.getLogger("zenith.gateway")


@dataclass
class GatewayConfig:
    """Configuration for the Zenith OpenAI-compatible gateway.

    Note: When `api_keys` is empty, the gateway runs unauthenticated and should
    only be bound to `127.0.0.1` (the `zenith gateway` CLI default).
    """

    restore_entities: Sequence[str] = field(default_factory=list)
    restore_actor: Optional[str] = None
    restore_purpose: str = "default"
    task: Optional[str] = None
    api_keys: Sequence[str] = field(default_factory=list)
    max_body_bytes: int = 1_048_576
    allow_insecure_image_urls: bool = False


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
    metrics: Optional[MetricsRegistry] = None,
) -> Any:
    """Create a FastAPI application enforcing privacy protection and tool-call policy gating.

    Note: `protector` always enforces (even if `ZENITH_MODE=monitor`), because monitor mode
    on privacy protection would forward raw PII/secrets to the upstream LLM provider.
    """
    try:
        from fastapi import FastAPI, Request, Response
        from fastapi.responses import JSONResponse
    except ImportError as e:
        raise ImportError(
            "zenith.gateway requires 'fastapi' and 'httpx'. Install with: pip install zenith-ai[gateway]"
        ) from e

    cfg = config or GatewayConfig()
    metrics_reg = metrics if metrics is not None else engine.metrics
    if not cfg.api_keys:
        logger.warning(
            "Zenith gateway created with empty api_keys (unauthenticated). "
            "Bind to 127.0.0.1 only or configure GatewayConfig(api_keys=[...])."
        )
    upstream_fn: UpstreamCallable = upstream if upstream is not None else _default_upstream_factory()
    app = FastAPI(title="Zenith Privacy & Action Gateway", version="0.4.1")

    def _merge_findings(counts: Dict[str, int], res: ProtectResult, max_risk: List[Any]) -> None:
        for f in res.findings:
            counts[f.entity] = counts.get(f.entity, 0) + 1
            metrics_reg.inc_privacy_entity(f.entity, f.action)
        if res.risk.score >= max_risk[0]:
            max_risk[0] = res.risk.score
            max_risk[1] = res.risk.band
            max_risk[2] = list(res.risk.factors)

    def _check_bearer_auth(auth_header: Optional[str]) -> bool:
        if not cfg.api_keys:
            return True
        if not auth_header or not auth_header.lower().startswith("bearer "):
            return False
        token = auth_header[7:].strip().encode("utf-8")
        matched = False
        for expected in cfg.api_keys:
            if hmac.compare_digest(token, expected.encode("utf-8")):
                matched = True
        return matched

    def _json_reply(status_code: int, content: Dict[str, Any]) -> JSONResponse:
        metrics_reg.inc_gateway_request(str(status_code))
        return JSONResponse(status_code=status_code, content=content)

    @app.get("/metrics")
    async def get_metrics(request: Request) -> Response:
        if not _check_bearer_auth(request.headers.get("authorization")):
            return _json_reply(401, {"error": {"message": "Unauthorized."}})
        return Response(
            content=render_prometheus_metrics(metrics_reg),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        request_id = uuid.uuid4().hex
        if not _check_bearer_auth(request.headers.get("authorization")):
            return _json_reply(401, {"error": {"message": "Unauthorized."}})

        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > cfg.max_body_bytes:
                    return _json_reply(413, {"error": {"message": "Request body too large."}})
            except ValueError:
                return _json_reply(400, {"error": {"message": "Invalid Content-Length header."}})

        raw_body = await request.body()
        if len(raw_body) > cfg.max_body_bytes:
            return _json_reply(413, {"error": {"message": "Request body too large."}})

        try:
            body = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return _json_reply(400, {"error": {"message": "Invalid JSON body."}})

        if not isinstance(body, dict):
            return _json_reply(400, {"error": {"message": "Request body must be a JSON object."}})

        if body.get("stream") is True:
            return _json_reply(
                400,
                {
                    "error": {
                        "message": "Streaming is disabled because it bypasses response inspection.",
                        "code": "streaming_unsupported",
                    }
                },
            )

        # Build upstream payload strictly from allow-listed keys; drop user and metadata.
        sanitized_body: Dict[str, Any] = {
            k: copy.deepcopy(body[k]) for k in ALLOWED_UPSTREAM_KEYS if k in body
        }
        for sk in SCALAR_NUMERIC_KEYS:
            if sk in sanitized_body:
                sval = sanitized_body[sk]
                if sval is not None and not isinstance(sval, (int, float, bool)):
                    return JSONResponse(
                        status_code=400,
                        content={"error": {"message": f"'{sk}' must be a number, boolean, or null."}},
                    )
        messages = sanitized_body.get("messages")
        if not isinstance(messages, list):
            return JSONResponse(status_code=400, content={"error": {"message": "'messages' must be a list."}})

        finding_counts: Dict[str, int] = {}
        max_risk: List[Any] = [0, "LOW", []]
        blocked_entities: set[str] = set()

        def _block_response() -> JSONResponse:
            return _json_reply(
                403,
                {
                    "error": {
                        "message": "Request blocked by Zenith privacy policy.",
                        "blocked_entities": sorted(blocked_entities),
                    }
                },
            )

        def _protect_str(val: str, purpose: str) -> Optional[str]:
            if engine.canary_registry.inspect_text(val) is not None:
                blocked_entities.add("CANARY")
                return None
            res = protector.protect(val, task=cfg.task, purpose=purpose)
            _merge_findings(finding_counts, res, max_risk)
            if res.decision == "BLOCK":
                for f in res.findings:
                    blocked_entities.add(f.entity)
                return None
            return res.text

        def _protect_nested_strings(val: Any, purpose: str) -> Tuple[Any, bool]:
            if isinstance(val, str):
                protected = _protect_str(val, purpose)
                return protected, (protected is None)
            if isinstance(val, list):
                out_list: List[Any] = []
                for item in val:
                    p_item, failed = _protect_nested_strings(item, purpose)
                    if failed:
                        return None, True
                    out_list.append(p_item)
                return out_list, False
            if isinstance(val, dict):
                out_dict: Dict[str, Any] = {}
                for dk, dv in val.items():
                    p_val, failed = _protect_nested_strings(dv, purpose)
                    if failed:
                        return None, True
                    out_dict[dk] = p_val
                return out_dict, False
            return val, False

        def _validate_image_url(url: str, purpose: str) -> bool:
            scheme = urllib.parse.urlsplit(url).scheme.lower()
            if not cfg.allow_insecure_image_urls and scheme != "https":
                return False
            res = protector.protect(url, task=cfg.task, purpose=purpose)
            _merge_findings(finding_counts, res, max_risk)
            if res.decision == "BLOCK" or res.findings:
                for f in res.findings:
                    blocked_entities.add(f.entity)
                return False
            return True

        # Protect every message before forwarding
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            purpose = "tool_result" if msg.get("role") == "tool" else cfg.restore_purpose
            if isinstance(msg.get("name"), str):
                protected_name = _protect_str(msg["name"], purpose)
                if protected_name is None:
                    return _block_response()
                msg["name"] = protected_name

            content = msg.get("content")
            if isinstance(content, str):
                protected = _protect_str(content, purpose)
                if protected is None:
                    return _block_response()
                msg["content"] = protected
            elif isinstance(content, list):
                for part in content:
                    if not isinstance(part, dict):
                        continue
                    if isinstance(part.get("text"), str):
                        protected = _protect_str(part["text"], purpose)
                        if protected is None:
                            return _block_response()
                        part["text"] = protected
                    if part.get("type") == "image_url" or "image_url" in part:
                        img_obj = part.get("image_url")
                        img_url = (
                            img_obj.get("url")
                            if isinstance(img_obj, dict)
                            else (img_obj if isinstance(img_obj, str) else None)
                        )
                        if isinstance(img_url, str) and not _validate_image_url(img_url, purpose):
                            return _block_response()

            tool_calls_in = msg.get("tool_calls")
            if isinstance(tool_calls_in, list):
                for tc in tool_calls_in:
                    if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                        fn = tc["function"]
                        if isinstance(fn.get("arguments"), str):
                            protected_args = _protect_str(fn["arguments"], purpose)
                            if protected_args is None:
                                return _block_response()
                            fn["arguments"] = protected_args

        # Protect tool definitions (description and parameter schema strings)
        req_tools = sanitized_body.get("tools")
        if isinstance(req_tools, list):
            for tool in req_tools:
                if not isinstance(tool, dict) or not isinstance(tool.get("function"), dict):
                    continue
                fn = tool["function"]
                if isinstance(fn.get("description"), str):
                    protected_desc = _protect_str(fn["description"], cfg.restore_purpose)
                    if protected_desc is None:
                        return _block_response()
                    fn["description"] = protected_desc
                if "parameters" in fn:
                    protected_params, failed = _protect_nested_strings(fn["parameters"], cfg.restore_purpose)
                    if failed:
                        return _block_response()
                    fn["parameters"] = protected_params

        # Protect stop, tool_choice, and response_format strings
        for extra_field in ("stop", "tool_choice", "response_format"):
            if extra_field in sanitized_body:
                protected_extra, failed = _protect_nested_strings(sanitized_body[extra_field], cfg.restore_purpose)
                if failed:
                    return _block_response()
                sanitized_body[extra_field] = protected_extra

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
                    if engine.canary_registry.inspect_text(c_content) is not None:
                        return _json_reply(
                            403,
                            {
                                "error": {
                                    "message": "Upstream response blocked by Zenith canary policy.",
                                    "blocked_entities": ["CANARY"],
                                }
                            },
                        )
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
                    def _restore_arg_leaves(val: Any, actor_name: str) -> Any:
                        if isinstance(val, str):
                            return protector.restore(
                                val,
                                actor=actor_name,
                                purpose=cfg.restore_purpose,
                                allow=cfg.restore_entities,
                            )
                        if isinstance(val, dict):
                            return {k: _restore_arg_leaves(v, actor_name) for k, v in val.items()}
                        if isinstance(val, list):
                            return [_restore_arg_leaves(v, actor_name) for v in val]
                        return val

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

                        eval_args = parsed_args
                        if cfg.restore_entities:
                            actor_name = cfg.restore_actor or "gateway"
                            eval_args = _restore_arg_leaves(parsed_args, actor_name)

                        eval_res = engine.evaluate(tool_name=tool_name, args=eval_args)
                        if eval_res.decision == Decision.ALLOW:
                            if cfg.restore_entities and eval_args != parsed_args:
                                fn["arguments"] = json.dumps(eval_args)
                            kept_calls.append(tc)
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
        return _json_reply(200, out_resp)

    return app
