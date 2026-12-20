"""Tests for VOTER_ID, DRIVING_LICENCE, and BANK_ACCOUNT privacy detectors."""

import json
from pathlib import Path

import pytest

from zenith.core.audit import AuditLogger
from zenith.core.types import Decision, RiskLevel
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector
from zenith.privacy.detectors import BuiltinRegexDetector

ROOT = Path(__file__).resolve().parents[2]


def _detect(text: str, *, context_window: int = 60):
    det = BuiltinRegexDetector(context_window=context_window)
    return det.detect(text)


# ------------------------------------------------------------------ True positives
@pytest.mark.parametrize(
    "text",
    [
        "My voter id is ABC1234567.",
        "EPIC number: xyz 9876543",
        '{"voter_id": "KLM-4567890"}',
    ],
)
def test_voter_id_true_positives(text: str) -> None:
    spans = [s for s in _detect(text) if s.entity == "VOTER_ID"]
    assert len(spans) == 1


@pytest.mark.parametrize(
    "text",
    [
        "Driving licence no: MH12 20190012345",
        "DL number is dl-01-2020-1234567",
        '{"driving_licence": "KA0520181234567"}',
        "Applicant submitted KA01 20210076543 for verification.",
    ],
)
def test_driving_licence_true_positives(text: str) -> None:
    spans = [s for s in _detect(text) if s.entity == "DRIVING_LICENCE"]
    assert len(spans) == 1


@pytest.mark.parametrize(
    "text",
    [
        "Credit to bank account 123456789012 please.",
        "Beneficiary a/c no: 98765432109876",
        '{"acct": "001122334455"}',
    ],
)
def test_bank_account_true_positives(text: str) -> None:
    spans = [s for s in _detect(text) if s.entity == "BANK_ACCOUNT"]
    assert len(spans) == 1


def test_bank_account_ifsc_proximity_boosts_confidence() -> None:
    without_ifsc = [s for s in _detect("Account: 123456789012") if s.entity == "BANK_ACCOUNT"]
    with_ifsc = [
        s for s in _detect("Account: 123456789012, IFSC: HDFC0001234") if s.entity == "BANK_ACCOUNT"
    ]
    assert len(without_ifsc) == 1 and len(with_ifsc) == 1
    assert with_ifsc[0].confidence > without_ifsc[0].confidence


# ------------------------------------------------------------------ True negatives & context guard
@pytest.mark.parametrize(
    "text",
    [
        "Order ORD1234567 shipped yesterday.",
        "Invoice INV-9876543 paid.",
        "Timestamp 1734748800123 recorded.",
        "UUID 550e8400-e29b-41d4-a716-446655440000",
        "Call support on +91 98765 43210.",
        "Reference code ABC1234567 without context.",
        "Tracking number 123456789012 without context.",
    ],
)
def test_no_false_positives_on_lookalikes_or_missing_context(text: str) -> None:
    spans = [s for s in _detect(text) if s.entity in ("VOTER_ID", "DRIVING_LICENCE", "BANK_ACCOUNT")]
    assert spans == [], f"Unexpected detection in {text!r}: {spans}"


# ------------------------------------------------------------------ Policy actions & restore
@pytest.mark.parametrize("action", ["tokenise", "mask", "redact", "block"])
def test_privacy_policy_actions_for_new_entities(action: str) -> None:
    pol = PrivacyPolicy.from_dict(
        {
            "default_action": "tokenise",
            "entities": {
                "VOTER_ID": action,
                "DRIVING_LICENCE": action,
                "BANK_ACCOUNT": action,
            },
        }
    )
    prot = Protector(pol, vault=InMemoryVault(), tenant="t1")
    sample = "Voter ID ABC1234567, DL MH12 20190012345, Bank account 123456789012"
    res = prot.protect(sample, purpose="kyc")
    if action == "block":
        assert res.decision == "BLOCK"
    else:
        assert "ABC1234567" not in res.text
        assert "20190012345" not in res.text
        assert "123456789012" not in res.text
        if action == "tokenise":
            # Deny-by-default restore: without allow=["VOTER_ID"], token is NOT restored
            denied = prot.restore(res.text, actor="agent", purpose="kyc", allow=[])
            assert "ABC1234567" not in denied
            allowed = prot.restore(
                res.text,
                actor="agent",
                purpose="kyc",
                allow=["VOTER_ID", "DRIVING_LICENCE", "BANK_ACCOUNT"],
            )
            assert "ABC1234567" in allowed
            assert "123456789012" in allowed


def test_audit_log_never_logs_new_ids_in_clear(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    pol = PrivacyPolicy.from_dict(
        {
            "default_action": "tokenise",
            "entities": {"VOTER_ID": "tokenise", "BANK_ACCOUNT": "tokenise"},
        }
    )
    prot = Protector(pol, vault=InMemoryVault(), tenant="t1")
    res = prot.protect("Voter ID ABC1234567 and account 123456789012", purpose="kyc")
    lg = AuditLogger(log_path)
    lg.log(
        decision=Decision.ALLOW,
        tool_name="kyc_check",
        args={"text": res.text},
        reason="ok",
        risk_level=RiskLevel.LOW,
        latency_us=1.0,
    )
    lg.close()
    raw = log_path.read_text(encoding="utf-8")
    assert "ABC1234567" not in raw
    assert "123456789012" not in raw


def test_benign_corpus_zero_false_positives_for_new_indian_detectors() -> None:
    corpus_path = ROOT / "tests" / "corpus" / "benign.jsonl"
    lines = [ln.strip() for ln in corpus_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) >= 200
    det = BuiltinRegexDetector()
    fps = []
    for ln in lines:
        rec = json.loads(ln)
        text = json.dumps(rec.get("args", {}))
        hits = [s for s in det.detect(text) if s.entity in ("VOTER_ID", "DRIVING_LICENCE", "BANK_ACCOUNT")]
        if hits:
            fps.append((rec.get("seq"), hits))
    assert fps == [], f"False positives on benign corpus: {fps}"
