"""Privacy Protector tokenisation and restoration example.

Shows how to tokenise PII locally with InMemoryVault and restore allowed
entities for an authorized actor and purpose.

Run from the repository root:
    python examples/privacy_protect.py
"""

from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector


def main() -> None:
    policy = PrivacyPolicy.from_dict(
        {
            "default_action": "tokenise",
            "entities": {"EMAIL": "tokenise", "AADHAAR": "block"},
        }
    )
    protector = Protector(policy, vault=InMemoryVault(), tenant="acme")

    protected = protector.protect("Email aarav@example.com about order #42", purpose="support")
    print(protected.text)

    restored = protector.restore(
        protected.text,
        actor="support-agent",
        purpose="support",
        allow=["EMAIL"],
    )
    print(restored)


if __name__ == "__main__":
    main()
