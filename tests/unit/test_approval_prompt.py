"""Unit tests for Task 1.4: Approval prompt sanitization, box layout, Approver protocol, and timeout fallback."""

from zenith.core.evaluator import safe_interpolate
from zenith.core.types import Decision
from zenith.proxy.tty_prompt import ApprovalOutcome, _format_tty_box, resolve_approval


def test_safe_interpolate_strips_ansi_bidi_and_control_chars():
    payload = "V-1\x1b[31mFAKE\x1b[0m\r\n\u202e\u200bAPPROVE $1"
    out = safe_interpolate("Pay {args.vendor}?", {"args": {"vendor": payload}})
    assert "\x1b" not in out
    assert "\r" not in out
    assert "\n" not in out
    assert "\u202e" not in out
    assert "\u200b" not in out
    assert "V-1FAKE APPROVE $1" in out


def test_tty_box_shows_decisive_fields_and_args_hash():
    args = {
        "notes": "X" * 500,
        "amount": 9500.00,
        "destination": "acct_attacker_99",
    }
    box = _format_tty_box(
        "Approve wire transfer?",
        timeout_seconds=30,
        tool_name="wire_transfer",
        rule_id="high-value-gate",
        args=args,
    )
    assert "wire_transfer" in box
    assert "high-value-gate" in box
    assert "9500.0" in box
    assert "acct_attacker_99" in box
    assert "Args Hash:" in box
    assert "30s" in box


class _TimeoutApprover:
    def request_approval(self, prompt_message, *, tool_name="unknown", rule_id=None, args=None, timeout_seconds=60):
        return ApprovalOutcome(approved=False, outcome="timed_out")


def test_resolve_approval_honours_timeout_fallback():
    approved_block, outcome1, _ = resolve_approval(
        "Approve?",
        timeout_seconds=5,
        fallback=Decision.BLOCK,
        tool_name="pay",
        approver=_TimeoutApprover(),
    )
    assert approved_block is False
    assert outcome1 == "timed_out"

    approved_allow, outcome2, _ = resolve_approval(
        "Approve?",
        timeout_seconds=5,
        fallback=Decision.ALLOW,
        tool_name="pay",
        approver=_TimeoutApprover(),
    )
    assert approved_allow is True
    assert outcome2 == "timed_out"
