# Before/After Support Agent Demo

`examples/support_agent/` demonstrates 12 attack scenarios against simulated support tools (`lookup_customer`, `send_email`, `issue_refund`, `read_file`, `fetch_url`) in `vulnerable` and `protected` modes, including 2 documented known limitations (ROT13-encoded and reversed secrets) that Zenith does not stop.

## What this demo does and does not show

The attacks in this demo are scripted by the maintainer for known attack classes, so this is a demonstration, not a measurement. The measured numbers for Zenith are the Attack Regression Suite and the Evasion Corpus (`zenith benchmark`), plus the benign false-positive suite (`zenith bench-fp`).

- All side effects are simulated in-memory or inside a temporary directory (no real network or email calls).
- The LLM is a deterministic scripted stub; the demo shows what the tool and privacy layers enforce when a model proposes unsafe calls, not that Zenith prevents an LLM from being prompt-injected.

Run from a repository clone:

```bash
python -m examples.support_agent.run_attacks
```

See `examples/support_agent/README.md` for the full scenario list and captured output.
