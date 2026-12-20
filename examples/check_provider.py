"""Live provider verification script for the Zenith OpenAI-compatible gateway.

Reads environment variables:
  ZENITH_CHECK_BASE_URL   Gateway base URL (default: http://127.0.0.1:8787/v1)
  ZENITH_CHECK_MODEL      Model name (default: gpt-4o-mini)
  ZENITH_CHECK_API_KEY    Gateway/provider API key (never printed)
  ZENITH_CHECK_AUDIT_LOG  Audit JSONL path to verify no raw Aadhaar leaks (default: zenith_audit.jsonl)

Requires the `openai` Python package (`pip install openai`).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

FAKE_EMAIL = "alice@example.com"
FAKE_AADHAAR = "234567890124"


def main() -> int:
    try:
        from openai import APIStatusError, OpenAI
    except ImportError:
        print("FAIL openai_import: 'openai' package is not installed. Run: pip install openai", file=sys.stderr)
        return 1

    base_url = os.environ.get("ZENITH_CHECK_BASE_URL", "http://127.0.0.1:8787/v1").strip()
    model = os.environ.get("ZENITH_CHECK_MODEL", "gpt-4o-mini").strip()
    api_key = os.environ.get("ZENITH_CHECK_API_KEY") or os.environ.get("OPENAI_API_KEY") or "local-gateway-key"
    audit_path = Path(os.environ.get("ZENITH_CHECK_AUDIT_LOG", "zenith_audit.jsonl"))

    client = OpenAI(base_url=base_url, api_key=api_key)
    failures = 0

    # 1. Non-streaming
    try:
        ns = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Reply with OK"}],
            stream=False,
        )
        content = ns.choices[0].message.content or ""
        print(f"PASS non_stream: received {len(content)} chars")
    except Exception as exc:
        print(f"FAIL non_stream: {exc.__class__.__name__}")
        failures += 1

    # 2. Streaming (buffered SSE)
    try:
        st = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Reply with OK"}],
            stream=True,
        )
        streamed = "".join(c.choices[0].delta.content or "" for c in st if c.choices)
        print(f"PASS stream: reassembled {len(streamed)} chars")
    except Exception as exc:
        print(f"FAIL stream: {exc.__class__.__name__}")
        failures += 1

    # 3. PII + Aadhaar check
    try:
        pii_resp = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": f"Email {FAKE_EMAIL} Aadhaar {FAKE_AADHAAR}"}],
            stream=False,
        )
        reply_text = pii_resp.choices[0].message.content or ""
        if FAKE_AADHAAR in reply_text or FAKE_EMAIL in reply_text:
            print("FAIL pii_aadhaar: raw PII/Aadhaar appeared in reply")
            failures += 1
        else:
            print("PASS pii_aadhaar: masked/protected in reply")
    except APIStatusError as exc:
        if exc.status_code == 403:
            print("PASS pii_aadhaar: blocked with HTTP 403 before upstream")
        else:
            print(f"FAIL pii_aadhaar: HTTP {exc.status_code}")
            failures += 1
    except Exception as exc:
        print(f"FAIL pii_aadhaar: {exc.__class__.__name__}")
        failures += 1

    if audit_path.exists():
        audit_text = audit_path.read_text(encoding="utf-8")
        if FAKE_AADHAAR in audit_text:
            print("FAIL audit_leak: raw Aadhaar found in audit log")
            failures += 1
        else:
            print("PASS audit_leak: raw Aadhaar absent from audit log")

    # 4. Tool-call request (skip cleanly if model/server does not support tools)
    try:
        tc_resp = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Look up ticket 42"}],
            tools=[
                {
                    "type": "function",
                    "function": {
                        "name": "lookup_ticket",
                        "description": "Look up a support ticket",
                        "parameters": {
                            "type": "object",
                            "properties": {"id": {"type": "string"}},
                            "required": ["id"],
                        },
                    },
                }
            ],
            stream=False,
        )
        tcs = tc_resp.choices[0].message.tool_calls or []
        print(f"PASS tool_calls: received {len(tcs)} tool call(s)")
    except APIStatusError as exc:
        if exc.status_code in (400, 404, 422, 501):
            print(f"SKIPPED tool_calls: server returned HTTP {exc.status_code} (tools unsupported)")
        else:
            print(f"FAIL tool_calls: HTTP {exc.status_code}")
            failures += 1
    except Exception as exc:
        print(f"FAIL tool_calls: {exc.__class__.__name__}")
        failures += 1

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
