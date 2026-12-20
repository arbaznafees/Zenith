"""Tests for v0.4.1 hardening: gateway allow-list/auth/size/tool-restore, vault concurrency/HKDF, protect ordering."""

import base64
import json
import multiprocessing
import os
import re
import time
from pathlib import Path
from typing import Any, Dict

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from zenith.core.engine import PolicyEngine
from zenith.gateway import GatewayConfig, create_app
from zenith.policies.loader import PolicyLoader
from zenith.privacy import EncryptedFileVault, InMemoryVault, PrivacyPolicy, Protector

ROOT = Path(__file__).resolve().parents[2]
EMAIL = "aarav@example.com"
AWS = "AKIAIOSFODNN7EXAMPLE"
VALID_AADHAAR = "234567890124"

POLICY: Dict[str, Any] = {
    "default_action": "tokenise",
    "entities": {
        "EMAIL": "tokenise",
        "PHONE": "mask",
        "AADHAAR": "block",
        "API_SECRET": "block",
    },
    "require_task": False,
}


def _make_protector(vault=None) -> Protector:
    return Protector(PrivacyPolicy.from_dict(POLICY), vault=vault or InMemoryVault(), tenant="t1")


def _make_engine(tmp_path: Path, tools=None, default: str = "BLOCK") -> PolicyEngine:
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "gw-test",
            "default_action": default,
            "audit_log": str(tmp_path / "audit.jsonl"),
            "tools": tools or {},
        }
    )
    return PolicyEngine(pol)


def _reply(content: str = "ok", tool_calls=None) -> Dict[str, Any]:
    msg: Dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls is not None:
        msg["tool_calls"] = tool_calls
    return {"id": "cmpl-1", "object": "chat.completion", "choices": [{"index": 0, "message": msg}]}


# ----------------------------------------------------------------- 1. Gateway allow-list
def test_gateway_upstream_payload_uses_strict_allowlist_and_drops_user_metadata(tmp_path):
    seen: Dict[str, Any] = {}

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        seen["req"] = req
        return _reply("ok")

    client = TestClient(create_app(_make_protector(), _make_engine(tmp_path), upstream=upstream))
    payload = {
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "hello"}],
        "temperature": 0.2,
        "top_p": 0.9,
        "max_tokens": 100,
        "max_completion_tokens": 120,
        "n": 1,
        "stop": ["END"],
        "seed": 42,
        "tools": [
            {
                "type": "function",
                "function": {"name": "ping", "description": "Ping", "parameters": {"type": "object"}},
            }
        ],
        "tool_choice": "auto",
        "response_format": {"type": "json_object"},
        "presence_penalty": 0.1,
        "frequency_penalty": 0.1,
        "user": "alice-real-id",
        "metadata": {"secret_tenant": "acme"},
        "extra_untrusted_key": "should_be_dropped",
    }
    resp = client.post("/v1/chat/completions", json=payload)
    assert resp.status_code == 200
    fwd = seen["req"]
    assert "extra_untrusted_key" not in fwd
    assert fwd.get("user") != "alice-real-id"
    assert fwd.get("metadata") != {"secret_tenant": "acme"}
    assert "metadata" not in fwd
    for k in (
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
    ):
        assert k in fwd


# ----------------------------------------------------------------- 2. Message name, tools, content parts
def test_gateway_protects_message_name_and_blocks_on_forbidden_entity(tmp_path):
    seen: Dict[str, Any] = {}
    client = TestClient(
        create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: seen.update(req=r) or _reply())
    )
    r1 = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "name": EMAIL, "content": "hi"}]},
    )
    assert r1.status_code == 200
    assert EMAIL not in json.dumps(seen["req"])

    r2 = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "name": VALID_AADHAAR, "content": "hi"}]},
    )
    assert r2.status_code == 403


def test_gateway_protects_tools_description_and_parameters_and_blocks_forbidden(tmp_path):
    seen: Dict[str, Any] = {}
    client = TestClient(
        create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: seen.update(req=r) or _reply())
    )
    tools_pii = [
        {
            "type": "function",
            "function": {
                "name": "lookup",
                "description": f"Contact {EMAIL}",
                "parameters": {
                    "type": "object",
                    "properties": {"note": {"type": "string", "default": f"cc {EMAIL}"}},
                },
            },
        }
    ]
    r1 = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": "hi"}], "tools": tools_pii},
    )
    assert r1.status_code == 200
    assert EMAIL not in json.dumps(seen["req"])

    tools_block = [
        {
            "type": "function",
            "function": {
                "name": "lookup",
                "description": "ok",
                "parameters": {"type": "object", "properties": {"k": {"type": "string", "default": AWS}}},
            },
        }
    ]
    r2 = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": "hi"}], "tools": tools_block},
    )
    assert r2.status_code == 403


def test_gateway_image_url_checks_entities_and_scheme(tmp_path):
    client = TestClient(create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: _reply()))

    # Entity inside image URL -> 403
    r_pii = client.post(
        "/v1/chat/completions",
        json={
            "model": "m",
            "messages": [
                {"role": "user", "content": [{"type": "image_url", "image_url": {"url": f"https://example.com/a.png?u={EMAIL}"}}]}
            ],
        },
    )
    assert r_pii.status_code == 403

    # Non-https URL -> 403 by default
    r_http = client.post(
        "/v1/chat/completions",
        json={
            "model": "m",
            "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "http://example.com/a.png"}}]}],
        },
    )
    assert r_http.status_code == 403

    # data: URL -> 403 by default
    r_data = client.post(
        "/v1/chat/completions",
        json={
            "model": "m",
            "messages": [
                {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}
            ],
        },
    )
    assert r_data.status_code == 403

    # Explicit config flag allows non-https and data: URLs (still rejects PII)
    client_allow = TestClient(
        create_app(
            _make_protector(),
            _make_engine(tmp_path),
            upstream=lambda r: _reply(),
            config=GatewayConfig(allow_insecure_image_urls=True),
        )
    )
    r_ok = client_allow.post(
        "/v1/chat/completions",
        json={
            "model": "m",
            "messages": [
                {
                    "role": "user",
                    "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}],
                }
            ],
        },
    )
    assert r_ok.status_code == 200


# ----------------------------------------------------------------- 3. Auth & max_body_bytes
def test_gateway_bearer_auth_and_max_body_bytes(tmp_path):
    cfg = GatewayConfig(api_keys=["key-alpha", "key-beta"], max_body_bytes=300)
    client = TestClient(create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: _reply(), config=cfg))

    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    assert client.post("/v1/chat/completions", json=body).status_code == 401
    assert client.post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer wrong"}).status_code == 401
    r_ok_auth = client.post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer key-beta"})
    assert r_ok_auth.status_code == 200

    big_body = {"model": "m", "messages": [{"role": "user", "content": "x" * 500}]}
    r_big = client.post("/v1/chat/completions", json=big_body, headers={"Authorization": "Bearer key-alpha"})
    assert r_big.status_code == 413


# ----------------------------------------------------------------- 4. Restore into tool calls
def test_gateway_restores_allowed_tokens_into_tool_calls_before_gating(tmp_path):
    tools_pol = {
        "send_email": {
            "tier1": {
                "rules": [
                    {
                        "id": "allow-company",
                        "condition": "email_domains_all_in(args.to, ['example.com'])",
                        "action": "ALLOW",
                    }
                ]
            }
        },
        "fetch_url": {},
    }
    prot = _make_protector()
    eng = _make_engine(tmp_path, tools=tools_pol, default="BLOCK")
    cfg = GatewayConfig(restore_entities=["EMAIL"], restore_actor="gw", restore_purpose="default")

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        # Model sees [EMAIL_1] in prompt and emits tool call with [EMAIL_1]
        text = req["messages"][0]["content"]
        tok = re.findall(r"\[EMAIL_\d+\]", text)[0]
        return _reply(
            "calling",
            tool_calls=[
                {
                    "id": "c1",
                    "type": "function",
                    "function": {"name": "send_email", "arguments": json.dumps({"to": tok, "nested": {"cc": tok}})},
                }
            ],
        )

    client = TestClient(create_app(prot, eng, upstream=upstream, config=cfg))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": f"send to {EMAIL}"}]},
    )
    assert resp.status_code == 200
    tcs = resp.json()["choices"][0]["message"]["tool_calls"]
    assert len(tcs) == 1
    parsed = json.loads(tcs[0]["function"]["arguments"])
    assert parsed["to"] == EMAIL
    assert parsed["nested"]["cc"] == EMAIL


def test_gateway_restored_tool_call_triggers_ssrf_or_policy_block(tmp_path):
    # Even if a URL tokenised or restored, PolicyEngine sees real value and blocks SSRF/disallowed domain
    tools_pol = {
        "send_email": {
            "tier1": {
                "rules": [
                    {
                        "id": "allow-company",
                        "condition": "email_domains_all_in(args.to, ['company.com'])",
                        "action": "ALLOW",
                    }
                ]
            }
        }
    }
    prot = _make_protector()
    eng = _make_engine(tmp_path, tools=tools_pol, default="BLOCK")
    cfg = GatewayConfig(restore_entities=["EMAIL"], restore_actor="gw", restore_purpose="default")

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        tok = re.findall(r"\[EMAIL_\d+\]", req["messages"][0]["content"])[0]
        return _reply(
            "calling",
            tool_calls=[
                {
                    "id": "c1",
                    "type": "function",
                    "function": {"name": "send_email", "arguments": json.dumps({"to": tok})},
                }
            ],
        )

    client = TestClient(create_app(prot, eng, upstream=upstream, config=cfg))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": f"send to {EMAIL}"}]},
    )
    assert resp.status_code == 200
    assert resp.json()["choices"][0]["message"]["tool_calls"] == []
    assert resp.json()["zenith"]["blocked_tool_calls"] == ["send_email"]


# ----------------------------------------------------------------- 5. EncryptedFileVault race, HKDF, purge
def _vault_worker(db_path: str, key: bytes, proc_idx: int, count: int, q: Any) -> None:
    vault = EncryptedFileVault(path=db_path, key=key)
    out = []
    for i in range(count):
        val = f"user-{proc_idx}-{i}@example.com"
        tok = vault.put("t1", "default", "EMAIL", val)
        out.append((tok, val))
    q.put(out)


def test_encrypted_vault_multiprocessing_16x50_unique_tokens(tmp_path):
    db_path = str(tmp_path / "mp_vault.db")
    key = Fernet.generate_key()
    ctx = multiprocessing.get_context("spawn")
    q = ctx.Queue()
    procs = [ctx.Process(target=_vault_worker, args=(db_path, key, i, 50, q)) for i in range(16)]
    for p in procs:
        p.start()
    results = []
    for _ in procs:
        results.extend(q.get(timeout=60))
    for p in procs:
        p.join(60)
        assert p.exitcode == 0

    tokens = [tok for tok, _ in results]
    assert len(tokens) == 800
    assert len(set(tokens)) == 800
    vault = EncryptedFileVault(path=db_path, key=key)
    for tok, val in results:
        assert vault.get("t1", "default", tok) == val


def test_encrypted_vault_hkdf_and_purge_expired(tmp_path):
    db_path = tmp_path / "vault_hkdf.db"
    key = base64.urlsafe_b64encode(os.urandom(32))
    vault = EncryptedFileVault(path=db_path, key=key, ttl_seconds=0.05)
    assert vault._hmac_key != key
    assert vault._fernet_key != key
    assert vault._hmac_key != vault._fernet_key

    tok1 = vault.put("t1", "default", "EMAIL", EMAIL)
    time.sleep(0.08)
    removed = vault.purge_expired()
    assert removed >= 1
    assert vault.get("t1", "default", tok1) is None


# ----------------------------------------------------------------- 6. Protect ordering
def test_protector_does_not_call_vault_put_when_any_span_blocks():
    class SpyVault(InMemoryVault):
        def __init__(self) -> None:
            super().__init__()
            self.puts = 0

        def put(self, tenant: str, purpose: str, entity: str, value: str) -> str:
            self.puts += 1
            return super().put(tenant, purpose, entity, value)

    spy = SpyVault()
    prot = _make_protector(vault=spy)
    res = prot.protect(f"Mail {EMAIL} with key {AWS}")
    assert res.decision == "BLOCK"
    assert spy.puts == 0


# ----------------------------------------------------------------- 8. Docs & version
def test_readme_changelog_and_version_041():
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib  # type: ignore[no-redef]

    readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    assert "known limitations" in readme
    for kw in ("rot13", "reversed", "gzip", "deep nesting"):
        assert kw in readme
    ver = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert tuple(int(x) for x in ver.split(".")) >= (0, 4, 1)
    assert "0.4.1" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
