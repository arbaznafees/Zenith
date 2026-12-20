"""OpenAI SDK client pointed at the local Zenith gateway.

Shows how to route OpenAI Python SDK requests through `zenith gateway` so PII
is protected before leaving your host. Requires `openai` (`pip install openai`),
a running gateway (`zenith gateway --privacy-policy privacy.yaml --policy zenith.yaml`),
and an upstream key (`ZENITH_UPSTREAM_API_KEY`). Untested against a live OpenAI key.

Run after starting `zenith gateway`:
    python examples/gateway_openai_sdk.py
"""

from openai import OpenAI


def main() -> None:
    client = OpenAI(
        base_url="http://127.0.0.1:8787/v1",
        api_key="local-gateway-key",
    )
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": "Email aarav@example.com about order #42"}],
    )
    print(resp.choices[0].message.content)


if __name__ == "__main__":
    main()
