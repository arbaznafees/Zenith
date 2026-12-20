"""v0.4.1 attack verification tests: gateway schema/size/auth/restore, vault concurrency/TTL, and protector."""

import base64
import json
import logging
import multiprocessing
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, Iterator

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from zenith.core.engine import PolicyEngine
from zenith.gateway import GatewayConfig, create_app
from zenith.policies.loader import PolicyLoader
from zenith.privacy import EncryptedFileVault, InMemoryVault, PrivacyPolicy, Protector

EMAIL = "aarav@example.com"
EVIL_EMAIL = "evil@attacker.io"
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


def _make_protector(vault=None, tenant: str = "t1") -> Protector:
    return Protector(PrivacyPolicy.from_dict(POLICY), vault=vault or InMemoryVault(), tenant=tenant)


def _make_engine(tmp_path: Path, tools=None, default: str = "BLOCK") -> PolicyEngine:
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "gw-verify",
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


# ----------------------------------------------------------------- (a) Gateway fields & scalar validation
def test_gateway_protects_all_text_bearing_fields_and_drops_unknown_keys(tmp_path):
    seen: Dict[str, Any] = {}

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        seen["req"] = req
        return _reply("ok")

    client = TestClient(create_app(_make_protector(), _make_engine(tmp_path), upstream=upstream))

    # Email in every text-bearing field must be protected or dropped
    payload = {
        "model": "gpt-4o-mini",
        "user": EMAIL,
        "metadata": {"owner": EMAIL},
        "unknown_top_level": EMAIL,
        "temperature": 0.5,
        "n": 1,
        "seed": 7,
        "stop": [f"STOP_{EMAIL}"],
        "tool_choice": {"type": "function", "function": {"name": f"fn_{EMAIL}"}},
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "resp",
                "description": f"contact {EMAIL}",
                "schema": {"type": "object", "properties": {"a": {"type": "string", "description": EMAIL}}},
            },
        },
        "messages": [{"role": "user", "name": EMAIL, "content": f"hello {EMAIL}"}],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "lookup",
                    "description": f"desc {EMAIL}",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "x": {"type": "string", "default": EMAIL, "enum": [EMAIL], "description": f"p {EMAIL}"}
                        },
                    },
                },
            }
        ],
    }
    r = client.post("/v1/chat/completions", json=payload)
    assert r.status_code == 200
    dumped = json.dumps(seen["req"])
    assert EMAIL not in dumped
    assert "unknown_top_level" not in seen["req"]
    assert "user" not in seen["req"]
    assert "metadata" not in seen["req"]


@pytest.mark.parametrize(
    "mutator",
    [
        lambda p: p.update({"user": VALID_AADHAAR}),  # dropped; wait - aadhaar in protected fields blocks:
        lambda p: p["messages"][0].update({"name": VALID_AADHAAR}),
        lambda p: p["tools"][0]["function"].update({"description": VALID_AADHAAR}),
        lambda p: p["tools"][0]["function"]["parameters"]["properties"]["x"].update({"default": VALID_AADHAAR}),
        lambda p: p["tools"][0]["function"]["parameters"]["properties"]["x"].update({"enum": [VALID_AADHAAR]}),
        lambda p: p["tools"][0]["function"]["parameters"]["properties"]["x"].update({"description": VALID_AADHAAR}),
        lambda p: p.update({"stop": VALID_AADHAAR}),
        lambda p: p.update({"tool_choice": {"type": "function", "function": {"name": VALID_AADHAAR}}}),
        lambda p: p["response_format"]["json_schema"].update({"description": VALID_AADHAAR}),
        lambda p: p["messages"][0].update(
            {"content": [{"type": "image_url", "image_url": {"url": f"https://example.com/i.png?q={VALID_AADHAAR}"}}]}
        ),
    ],
)
def test_gateway_blocks_aadhaar_in_all_protected_fields(tmp_path, mutator):
    called = []
    client = TestClient(
        create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: called.append(r) or _reply())
    )
    base: Dict[str, Any] = {
        "model": "m",
        "messages": [{"role": "user", "name": "alice", "content": "hi"}],
        "stop": ["END"],
        "tool_choice": "auto",
        "response_format": {"type": "json_schema", "json_schema": {"name": "s", "description": "ok"}},
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "t",
                    "description": "ok",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "x": {"type": "string", "default": "a", "enum": ["a"], "description": "d"}
                        },
                    },
                },
            }
        ],
    }
    mutator(base)
    resp = client.post("/v1/chat/completions", json=base)
    if base.get("user") == VALID_AADHAAR:
        # user is dropped before upstream, so it never reaches upstream
        assert VALID_AADHAAR not in json.dumps(called)
    else:
        assert resp.status_code == 403
        assert not called


@pytest.mark.parametrize(
    "field,bad_val",
    [
        ("temperature", "hot"),
        ("top_p", [0.9]),
        ("max_tokens", "100"),
        ("max_completion_tokens", {"n": 1}),
        ("n", "1"),
        ("seed", "42"),
        ("presence_penalty", "0.1"),
        ("frequency_penalty", ["bad"]),
    ],
)
def test_gateway_scalar_keys_reject_non_numeric_values(tmp_path, field, bad_val):
    client = TestClient(create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: _reply()))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": "hi"}], field: bad_val},
    )
    assert resp.status_code == 400


# ----------------------------------------------------------------- (b) Size limit on actual bytes read
def test_gateway_enforces_max_body_bytes_without_content_length(tmp_path):
    cfg = GatewayConfig(max_body_bytes=120)
    client = TestClient(create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: _reply(), config=cfg))

    payload = json.dumps({"model": "m", "messages": [{"role": "user", "content": "x" * 400}]}).encode("utf-8")

    def _chunked() -> Iterator[bytes]:
        for i in range(0, len(payload), 40):
            yield payload[i : i + 40]

    # Generator content uses Transfer-Encoding: chunked (no Content-Length header)
    resp = client.post("/v1/chat/completions", content=_chunked(), headers={"Content-Type": "application/json"})
    assert resp.status_code == 413


# ----------------------------------------------------------------- (c) Auth + loud warning + CLI host default
def test_gateway_auth_edge_cases_and_empty_api_keys_warning(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="zenith.gateway"):
        create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: _reply())
    assert any("api_keys" in rec.message.lower() or "unauthenticated" in rec.message.lower() for rec in caplog.records)

    cfg = GatewayConfig(api_keys=["super-secret-key"])
    client = TestClient(create_app(_make_protector(), _make_engine(tmp_path), upstream=lambda r: _reply(), config=cfg))
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}

    assert client.post("/v1/chat/completions", json=body).status_code == 401
    assert client.post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer"}).status_code == 401
    assert client.post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer "}).status_code == 401
    assert client.post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer x"}).status_code == 401
    r_long = client.post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer " + "x" * 100})
    assert r_long.status_code == 401
    assert (
        client.post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer super-secret-key"}).status_code
        == 200
    )


def test_gateway_cli_defaults_to_localhost():
    import inspect

    from zenith.cli.main import gateway

    sig = inspect.signature(gateway)
    assert sig.parameters["host"].default.default == "127.0.0.1"


# ----------------------------------------------------------------- (d) Restore into tool calls + tenant/purpose/spoof
def test_gateway_restores_tool_call_and_blocks_disallowed_domain_plus_tenant_purpose_spoof(tmp_path):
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
    vault = InMemoryVault()
    prot = Protector(PrivacyPolicy.from_dict(POLICY), vault=vault, tenant="t1")
    eng = _make_engine(tmp_path, tools=tools_pol, default="BLOCK")
    cfg = GatewayConfig(restore_entities=["EMAIL"], restore_actor="gw", restore_purpose="default")

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        tok = re.findall(r"\[EMAIL_\d+\]", req["messages"][0]["content"])[0]
        return _reply(
            "See [EMAIL_99]",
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
        json={"model": "m", "messages": [{"role": "user", "content": f"send to {EVIL_EMAIL}"}]},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["choices"][0]["message"]["tool_calls"] == []
    assert data["zenith"]["blocked_tool_calls"] == ["send_email"]
    # Forged [EMAIL_99] in assistant content is flagged as TOKEN_SPOOF
    assert "TOKEN_SPOOF" in data["zenith"]["findings"]

    # Cross-tenant and cross-purpose restoration are denied
    tok = prot.protect(f"mail {EVIL_EMAIL}", purpose="default").text
    assert prot.restore(tok, actor="gw", purpose="other", allow=["EMAIL"]) == tok
    other_tenant = Protector(PrivacyPolicy.from_dict(POLICY), vault=vault, tenant="t2")
    assert other_tenant.restore(tok, actor="gw", purpose="default", allow=["EMAIL"]) == tok


# ----------------------------------------------------------------- (e) EncryptedFileVault 16x50, wrong key, TTL purge
def _mp_worker(db_path: str, key: bytes, proc_idx: int, n: int, q: Any) -> None:
    v = EncryptedFileVault(path=db_path, key=key)
    res = []
    for i in range(n):
        val = f"p{proc_idx}-u{i}@example.com"
        tok = v.put("t1", "default", "EMAIL", val)
        res.append((tok, val))
    q.put(res)


def test_encrypted_vault_attack_verification(tmp_path):
    db_path = tmp_path / "mp_verify.db"
    key = Fernet.generate_key()
    ctx = multiprocessing.get_context("spawn")
    q = ctx.Queue()
    procs = [ctx.Process(target=_mp_worker, args=(str(db_path), key, i, 50, q)) for i in range(16)]
    for p in procs:
        p.start()
    all_pairs = []
    for _ in procs:
        all_pairs.extend(q.get(timeout=120))
    for p in procs:
        p.join(120)
        assert p.exitcode == 0

    assert len(all_pairs) == 800
    assert len({tok for tok, _ in all_pairs}) == 800

    v = EncryptedFileVault(path=db_path, key=key)
    for tok, val in all_pairs:
        assert v.get("t1", "default", tok) == val

    wrong_key = base64.urlsafe_b64encode(os.urandom(32))
    assert EncryptedFileVault(path=db_path, key=wrong_key).get("t1", "default", all_pairs[0][0]) is None

    # Raw sqlite file must not contain any plaintext value
    raw_bytes = db_path.read_bytes()
    for _, val in all_pairs[:20]:
        assert val.encode("utf-8") not in raw_bytes

    # TTL purge removes rows in sqlite
    ttl_db = tmp_path / "ttl.db"
    tv = EncryptedFileVault(path=ttl_db, key=key, ttl_seconds=0.05)
    tv.put("t1", "default", "EMAIL", EMAIL)
    time.sleep(0.08)
    assert tv.purge_expired() >= 1
    with sqlite3.connect(str(ttl_db)) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM vault_entries").fetchone()[0]
    assert cnt == 0


# ----------------------------------------------------------------- (f) Protector no side effects on BLOCK
def test_protector_no_vault_side_effects_when_blocked():
    vault = InMemoryVault()
    prot = _make_protector(vault=vault)
    res = prot.protect(f"Email {EMAIL} and Aadhaar {VALID_AADHAAR}")
    assert res.decision == "BLOCK"
    assert not vault.has_token("t1", "[EMAIL_1]")
