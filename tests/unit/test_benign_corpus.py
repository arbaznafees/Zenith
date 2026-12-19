"""False-positive rate regression test against realistic benign tool calls."""

import json
from pathlib import Path

from zenith.core.engine import PolicyEngine
from zenith.core.types import Decision
from zenith.policies.loader import PolicyLoader

CORPUS_PATH = Path(__file__).resolve().parents[1] / "corpus" / "benign.jsonl"


def test_benign_corpus_false_positive_rate(tmp_path):
    records = [json.loads(line) for line in CORPUS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(records) >= 150

    policy = PolicyLoader.load_from_dict(
        {
            "policy_id": "benign-corpus-eval",
            "default_action": "ALLOW",
            "audit_log": str(tmp_path / "audit.jsonl"),
            "tools": {
                "send_email": {"shields": {"injection": {"fields": ["command", "query"]}}},
                "add_note": {"shields": {"injection": {"fields": ["command", "query"]}}},
                "fetch": {},
            },
        }
    )
    engine = PolicyEngine(policy)

    false_positives = []
    for idx, rec in enumerate(records):
        res = engine.evaluate(rec["tool"], rec["args"])
        if res.decision != Decision.ALLOW:
            false_positives.append((idx, rec["tool"], res.reason))

    fp_rate = len(false_positives) / len(records)
    print(f"\nBenign corpus FP rate: {len(false_positives)}/{len(records)} ({fp_rate:.2%})")
    assert fp_rate < 0.02, f"False-positive rate {fp_rate:.2%} >= 2%: {false_positives[:5]}"
