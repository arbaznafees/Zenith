# Quickstart: Privacy Protector

Use `Protector` to tokenise, mask, redact, or block sensitive data inside your Python process.

```python
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector

policy = PrivacyPolicy.from_yaml("privacy.yaml")
protector = Protector(policy, vault=InMemoryVault(), tenant="acme")

protected = protector.protect("Email aarav@example.com about order #42", purpose="support")
print(protected.text)
# Email [EMAIL_1] about order #42

restored = protector.restore(
    protected.text,
    actor="support-agent",
    purpose="support",
    allow=["EMAIL"],
)
print(restored)
# Email aarav@example.com about order #42
```

For persistent encrypted storage, use `EncryptedFileVault(path=..., key=..., ttl_seconds=...)` (requires `zenith-ai[crypto]`). See [Privacy Reference](../privacy.md) for the risk score formula and vault details, and `examples/privacy_protect.py` for a runnable script.
