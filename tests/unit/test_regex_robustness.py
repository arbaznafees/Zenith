"""Regex robustness and ReDoS performance guard tests."""

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List

import pytest

from zenith.core.shields import _CC_CANDIDATE_REGEX, AutonomousThreatShield
from zenith.privacy.detectors import BuiltinRegexDetector

BUDGET_SECONDS = 2.0


def _run_with_timeout(fn: Callable[[], Any], *, timeout: float = 5.0) -> float:
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(fn)
        fut.result(timeout=timeout)
    return time.perf_counter() - t0


@pytest.mark.parametrize(
    "label,payload",
    [
        ("1mb_digits", "4" * 1_000_000),
        ("1mb_seps", " -." * 333_333),
        ("100k_4111_groups", "4111 " * 100_000),
        ("near_match_cc_hyphens", "4111-" * 50_000),
        ("near_match_voter", "ABC" + "1" * 200_000),
        ("near_match_aws", "AKIA" * 50_000),
        ("near_match_email", "a@" * 50_000),
        ("near_match_url", "http://" * 50_000),
    ],
    ids=[
        "1mb_digits",
        "1mb_seps",
        "100k_4111_groups",
        "near_match_cc_hyphens",
        "near_match_voter",
        "near_match_aws",
        "near_match_email",
        "near_match_url",
    ],
)
def test_shields_and_detectors_finish_under_budget_on_1mb_adversarial(label: str, payload: str) -> None:
    shield = AutonomousThreatShield(max_inspect_bytes=2_000_000)
    det = BuiltinRegexDetector()

    t_shield = _run_with_timeout(lambda: shield.inspect_arguments({"text": payload}))
    assert t_shield < BUDGET_SECONDS, f"AutonomousThreatShield took {t_shield:.3f}s on {label}"

    t_det = _run_with_timeout(lambda: det.detect(payload))
    assert t_det < BUDGET_SECONDS, f"BuiltinRegexDetector took {t_det:.3f}s on {label}"

    t_cc = _run_with_timeout(lambda: list(_CC_CANDIDATE_REGEX.finditer(payload)))
    assert t_cc < BUDGET_SECONDS, f"_CC_CANDIDATE_REGEX took {t_cc:.3f}s on {label}"


def test_deeply_nested_json_fails_closed_fast() -> None:
    shield = AutonomousThreatShield()
    obj: Dict[str, Any] = {"leaf": "4111 " * 100}
    for _ in range(80):
        obj = {"nested": obj}

    t_nested = _run_with_timeout(lambda: shield.inspect_arguments(obj))
    assert t_nested < 0.5, f"Deeply nested JSON took {t_nested:.3f}s"
    res = shield.inspect_arguments(obj)
    assert res is not None


def test_large_whitespace_and_card_near_matches_no_catastrophic_backtracking() -> None:
    # Spaces/hyphens interspersed with digits (classic ReDoS shape for (?:[ -]*?\d){...})
    adversarial: List[str] = [
        "4" + (" " * 50_000) + "1",
        "4" + ("-" * 50_000) + "1",
        "6011" + (" -" * 25_000) + "9",
        "5018" + (" " * 40_000) + "1",
    ]
    det = BuiltinRegexDetector()
    shield = AutonomousThreatShield(max_inspect_bytes=1_000_000)
    for sample in adversarial:
        t1 = _run_with_timeout(lambda s=sample: list(_CC_CANDIDATE_REGEX.finditer(s)))
        t2 = _run_with_timeout(lambda s=sample: det.detect(s))
        t3 = _run_with_timeout(lambda s=sample: shield.inspect_arguments({"x": s}))
        assert max(t1, t2, t3) < BUDGET_SECONDS
