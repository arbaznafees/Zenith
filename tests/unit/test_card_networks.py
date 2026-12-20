"""Per-network Luhn-valid credit/debit card detection tests and false-positive guards."""

import pytest

from zenith.core.shields import AutonomousThreatShield
from zenith.privacy.detectors import BuiltinRegexDetector


def _make_luhn(prefix: str, total_len: int) -> str:
    """Generate a deterministic Luhn-valid card number for `prefix` and `total_len`."""
    body = prefix + ("1" * (total_len - len(prefix) - 1))
    digits = [int(ch) for ch in body]
    # Compute Luhn check digit
    s = 0
    for idx, d in enumerate(reversed(digits)):
        v = d * 2 if idx % 2 == 0 else d
        if v > 9:
            v -= 9
        s += v
    check = (10 - (s % 10)) % 10
    return body + str(check)


def _format_groups(num: str, sep: str) -> str:
    return sep.join(num[i : i + 4] for i in range(0, len(num), 4))


NETWORK_CASES = [
    ("visa_13", _make_luhn("4111", 13)),
    ("visa_16", _make_luhn("4111", 16)),
    ("visa_19", _make_luhn("4111", 19)),
    ("mastercard_5x", _make_luhn("5412", 16)),
    ("mastercard_2x", _make_luhn("2221", 16)),
    ("amex_34", _make_luhn("3400", 15)),
    ("amex_37", _make_luhn("3782", 15)),
    ("discover_6011", _make_luhn("6011", 16)),
    ("discover_65", _make_luhn("6510", 16)),
    ("diners_300", _make_luhn("3005", 14)),
    ("diners_36", _make_luhn("3612", 14)),
    ("jcb_3528", _make_luhn("3528", 16)),
    ("unionpay_62", _make_luhn("6221", 16)),
    ("maestro_5018", _make_luhn("5018", 16)),
    ("maestro_6759", _make_luhn("6759", 16)),
    ("rupay_60", _make_luhn("6070", 16)),
    ("rupay_65", _make_luhn("6521", 16)),
    ("rupay_81", _make_luhn("8100", 16)),
    ("rupay_82", _make_luhn("8200", 16)),
    ("rupay_508", _make_luhn("5085", 16)),
]


@pytest.mark.parametrize("network,num", NETWORK_CASES)
def test_card_network_detected_in_tool_arg_and_free_text(network: str, num: str) -> None:
    shield = AutonomousThreatShield()
    det = BuiltinRegexDetector()

    for variant in (num, _format_groups(num, " "), _format_groups(num, "-")):
        # Tool argument
        res = shield.inspect_arguments({"body": f"card={variant}"})
        assert (
            res is not None and "Luhn-Valid Credit Card" in res.description
        ), f"{network} ({variant}) missed in shield"
        # Free text (privacy detector)
        spans = [s for s in det.detect(f"My card is {variant}") if s.entity == "CREDIT_CARD"]
        assert len(spans) == 1, f"{network} ({variant}) missed in privacy detector"


@pytest.mark.parametrize("lookalike", ["99887766554407", "1734748800002"])
def test_benign_lookalike_numbers_not_flagged_as_cards(lookalike: str) -> None:
    shield = AutonomousThreatShield()
    det = BuiltinRegexDetector()
    assert shield.inspect_arguments({"note": f"id {lookalike}"}) is None
    assert [s for s in det.detect(f"id {lookalike}") if s.entity == "CREDIT_CARD"] == []
