"""Thread-safe in-process Prometheus text-format metrics with bounded label sets.

Security properties enforced:
- Bounded label cardinality: all label values are validated against fixed allow-lists
  or policy-registered rule IDs; arbitrary user input (tool names, args) is never emitted.
- Prometheus label escaping for backslash, double-quote, and newline characters.
"""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import Dict, Iterable, Optional, Set, Tuple

_ALLOWED_DECISIONS: Set[str] = {"ALLOW", "BLOCK", "REQUIRE_APPROVAL"}
_ALLOWED_MODES: Set[str] = {"enforce", "monitor"}
_BUILTIN_RULE_IDS: Set[str] = {
    "builtin-threat-shield",
    "split-secret-dlp",
    "canary-token-triggered",
    "taint-tracking-defense",
    "task-scope-violation",
    "task-max-calls-exceeded",
    "invalid-value-field",
    "velocity-circuit-breaker",
    "mcp-tool-not-allowed",
    "mcp-rug-pull-detected",
    "default",
}
_ALLOWED_ENTITIES: Set[str] = {
    "EMAIL",
    "PHONE",
    "AADHAAR",
    "PAN",
    "GSTIN",
    "IFSC",
    "UPI_ID",
    "CREDIT_CARD",
    "API_SECRET",
    "PERSON",
    "LOCATION",
    "TOKEN_SPOOF",
}
_ALLOWED_ACTIONS: Set[str] = {"allow", "redact", "mask", "tokenise", "generalise", "block"}
_ALLOWED_STATUSES: Set[str] = {"200", "400", "401", "403", "413", "500", "502"}


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class MetricsRegistry:
    """Thread-safe counter registry rendering Prometheus text exposition format."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._decisions: Dict[Tuple[str, str], int] = defaultdict(int)
        self._rule_hits: Dict[str, int] = defaultdict(int)
        self._privacy_entities: Dict[Tuple[str, str], int] = defaultdict(int)
        self._gateway_requests: Dict[str, int] = defaultdict(int)
        self._known_rule_ids: Set[str] = set(_BUILTIN_RULE_IDS)

    def register_rule_ids(self, rule_ids: Iterable[str]) -> None:
        with self._lock:
            for rid in rule_ids:
                if len(self._known_rule_ids) >= 512:
                    break
                if rid and len(rid) <= 64:
                    self._known_rule_ids.add(rid)

    def inc_decision(self, decision: str, mode: str) -> None:
        d = decision if decision in _ALLOWED_DECISIONS else "OTHER"
        m = mode if mode in _ALLOWED_MODES else "enforce"
        with self._lock:
            self._decisions[(d, m)] += 1

    def inc_rule_hit(self, rule_id: Optional[str]) -> None:
        rid = rule_id or "default"
        with self._lock:
            bounded = rid if rid in self._known_rule_ids else "other"
            self._rule_hits[bounded] += 1

    def inc_privacy_entity(self, entity_type: str, action: str) -> None:
        ent = entity_type if entity_type in _ALLOWED_ENTITIES else "OTHER"
        act = action if action in _ALLOWED_ACTIONS else "other"
        with self._lock:
            self._privacy_entities[(ent, act)] += 1

    def inc_gateway_request(self, status: str) -> None:
        st = status if status in _ALLOWED_STATUSES else "other"
        with self._lock:
            self._gateway_requests[st] += 1

    def snapshot(
        self,
    ) -> Tuple[
        Dict[Tuple[str, str], int],
        Dict[str, int],
        Dict[Tuple[str, str], int],
        Dict[str, int],
    ]:
        with self._lock:
            return (
                dict(self._decisions),
                dict(self._rule_hits),
                dict(self._privacy_entities),
                dict(self._gateway_requests),
            )


DEFAULT_METRICS = MetricsRegistry()


def render_prometheus_metrics(registry: Optional[MetricsRegistry] = None) -> str:
    """Render Prometheus text exposition format (0.0.4) from `registry`."""
    reg = registry or DEFAULT_METRICS
    decisions, rule_hits, entities, gw_reqs = reg.snapshot()
    lines = [
        "# HELP zenith_decisions_total Total policy engine decisions by decision and mode.",
        "# TYPE zenith_decisions_total counter",
    ]
    for (dec, mode), val in sorted(decisions.items()):
        lines.append(
            f'zenith_decisions_total{{decision="{_escape_prom_label(dec)}",mode="{_escape_prom_label(mode)}"}} {val}'
        )

    lines.extend(
        [
            "# HELP zenith_rule_hits_total Total policy rule or shield hits by bounded rule_id.",
            "# TYPE zenith_rule_hits_total counter",
        ]
    )
    for rid, val in sorted(rule_hits.items()):
        lines.append(f'zenith_rule_hits_total{{rule_id="{_escape_prom_label(rid)}"}} {val}')

    lines.extend(
        [
            "# HELP zenith_privacy_entities_total Total privacy entity detections by entity_type and action.",
            "# TYPE zenith_privacy_entities_total counter",
        ]
    )
    for (ent, act), val in sorted(entities.items()):
        lines.append(
            f'zenith_privacy_entities_total{{action="{_escape_prom_label(act)}",'
            f'entity_type="{_escape_prom_label(ent)}"}} {val}'
        )

    lines.extend(
        [
            "# HELP zenith_gateway_requests_total Total gateway HTTP responses by status code.",
            "# TYPE zenith_gateway_requests_total counter",
        ]
    )
    for st, val in sorted(gw_reqs.items()):
        lines.append(f'zenith_gateway_requests_total{{status="{_escape_prom_label(st)}"}} {val}')

    return "\n".join(lines) + "\n"
