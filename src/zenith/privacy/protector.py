"""Core Protector engine for zenith.privacy.

Security properties enforced:
- Fail-closed protection: any detector or vault exception returns decision='BLOCK', text='', verification='failed'.
- Verification pass re-scans output to ensure no detected span remains raw.
- `Finding` objects never store raw sensitive values (`repr` cannot leak secrets).
- `restore()` is deny-by-default: requires explicit entity allow-list, matching tenant, matching purpose,
  and valid TTL, and audits every attempt without raw values.
- `inspect_response()` detects unrecognised `[ENTITY_N]` tokens (`TOKEN_SPOOF`).
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

from zenith.core.audit import AuditLogger
from zenith.core.types import Decision, RiskLevel
from zenith.privacy.detectors import (
    BuiltinRegexDetector,
    CustomTermsDetector,
    Detector,
    Span,
    resolve_overlaps,
)
from zenith.privacy.policy import PrivacyAction, PrivacyPolicy
from zenith.privacy.vault import InMemoryVault, Vault

_TOKEN_PATTERN = re.compile(r"\[([A-Z][A-Z0-9_]*)_(\d+)\]")

_RISK_WEIGHTS: Dict[str, int] = {
    "EMAIL": 10,
    "PHONE": 10,
    "PERSON": 10,
    "UPI_ID": 15,
    "IFSC": 15,
    "PAN": 25,
    "GSTIN": 25,
    "CREDIT_CARD": 30,
    "AADHAAR": 40,
    "API_SECRET": 50,
}


@dataclass(frozen=True)
class Finding:
    """Metadata for a single detected sensitive span (never stores the raw value)."""

    entity: str
    start: int
    end: int
    action: str
    confidence: float
    detector: str


@dataclass(frozen=True)
class RiskReport:
    """Heuristic risk score and contributing factors (not a certified rating)."""

    score: int
    band: str  # "LOW" | "MEDIUM" | "HIGH"
    factors: List[str] = field(default_factory=list)


@dataclass
class ProtectResult:
    """Outcome of protecting or inspecting text."""

    decision: str  # "ALLOW" | "BLOCK"
    text: str
    findings: List[Finding]
    risk: RiskReport
    verification: str  # "passed" | "failed"
    session_id: str


def _mask_value(raw: str) -> str:
    """Keep at most the last 4 chars and never more than 30% of the value."""
    n = len(raw)
    if n <= 1:
        return "*" * n
    keep = min(4, int(n * 0.30))
    if keep <= 0:
        return "*" * n
    return ("*" * (n - keep)) + raw[-keep:]


def _generalise_value(entity: str, raw: str) -> str:
    if entity == "EMAIL" and "@" in raw:
        return f"*@{raw.split('@', 1)[1]}"
    return f"[GENERALISED:{entity}]"


def _compute_risk(
    findings: Sequence[Finding],
    *,
    decision: str,
    verification: str,
    has_spoof: bool = False,
) -> RiskReport:
    total = 0
    factors: List[str] = []
    for f in findings:
        weight = _RISK_WEIGHTS.get(f.entity, 10)
        total += weight
        factors.append(f"{f.entity} ({f.action}, +{weight})")

    if decision == "BLOCK":
        total = max(total, 80)
        factors.append("BLOCK decision triggered (floor 80)")
    if verification == "failed":
        total = max(total, 80)
        factors.append("Verification failed (floor 80)")
    if has_spoof:
        total = max(total, 80)
        factors.append("TOKEN_SPOOF detected (floor 80)")

    score = min(100, total)
    band = "LOW" if score < 20 else ("MEDIUM" if score < 60 else "HIGH")
    return RiskReport(score=score, band=band, factors=factors)


class Protector:
    """Detects, protects, verifies, and selectively restores sensitive data."""

    def __init__(
        self,
        policy: PrivacyPolicy,
        vault: Optional[Vault] = None,
        tenant: str = "default",
        extra_detectors: Optional[Sequence[Detector]] = None,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self.policy = policy
        self.vault: Vault = vault if vault is not None else InMemoryVault()
        self.tenant = tenant
        self.session_id = uuid.uuid4().hex
        self.audit_events: List[Dict[str, Any]] = []
        self._audit_logger = audit_logger

        detectors: List[Detector] = [BuiltinRegexDetector()]
        if policy.custom_terms:
            detectors.append(CustomTermsDetector(policy.custom_terms))
        if extra_detectors:
            detectors.extend(extra_detectors)
        self._detectors = detectors

    def _detect_all(self, text: str) -> List[Span]:
        raw_spans: List[Span] = []
        for det in self._detectors:
            raw_spans.extend(det.detect(text))
        return resolve_overlaps(raw_spans)

    def _apply_action(self, entity: str, action: PrivacyAction, raw: str, purpose: str) -> str:
        if action == "tokenise":
            return self.vault.put(self.tenant, purpose, entity, raw)
        if action == "redact":
            return f"[REDACTED:{entity}]"
        if action == "mask":
            return _mask_value(raw)
        if action == "generalise":
            return _generalise_value(entity, raw)
        return raw

    def protect(self, text: str, task: Optional[str] = None, purpose: str = "default") -> ProtectResult:
        """Detect, transform, and verify sensitive spans in `text` before external egress.

        Privacy protection always enforces regardless of `ZENITH_MODE`: monitor mode
        must never allow raw PII/secrets to be sent to an upstream LLM provider.
        """
        if self.policy.require_task and (not task or task not in self.policy.tasks):
            risk = _compute_risk([], decision="BLOCK", verification="failed")
            return ProtectResult(
                decision="BLOCK",
                text="",
                findings=[],
                risk=risk,
                verification="failed",
                session_id=self.session_id,
            )

        try:
            spans = self._detect_all(text)
            findings: List[Finding] = []
            pending: List[tuple[int, int, str, PrivacyAction]] = []
            blocked = False

            for sp in spans:
                action = self.policy.action_for(sp.entity, task=task)
                findings.append(
                    Finding(
                        entity=sp.entity,
                        start=sp.start,
                        end=sp.end,
                        action=action,
                        confidence=sp.confidence,
                        detector=sp.detector,
                    )
                )
                if action == "block":
                    blocked = True
                elif action != "allow":
                    pending.append((sp.start, sp.end, sp.entity, action))

            if blocked:
                risk = _compute_risk(findings, decision="BLOCK", verification="passed")
                return ProtectResult(
                    decision="BLOCK",
                    text="",
                    findings=findings,
                    risk=risk,
                    verification="passed",
                    session_id=self.session_id,
                )

            replacements: List[tuple[int, int, str]] = []
            for start, end, entity, action in pending:
                raw_val = text[start:end]
                repl = self._apply_action(entity, action, raw_val, purpose)
                replacements.append((start, end, repl))

            # Apply right-to-left so offsets stay valid
            out = text
            for start, end, repl in sorted(replacements, key=lambda r: r[0], reverse=True):
                out = out[:start] + repl + out[end:]

            # Verification pass: re-run detectors over transformed output
            verify_spans = self._detect_all(out)
            for vsp in verify_spans:
                v_action = self.policy.action_for(vsp.entity, task=task)
                if v_action in ("tokenise", "redact", "block", "generalise"):
                    # Raw entity still present when it should have been removed/replaced
                    risk = _compute_risk(findings, decision="BLOCK", verification="failed")
                    return ProtectResult(
                        decision="BLOCK",
                        text="",
                        findings=findings,
                        risk=risk,
                        verification="failed",
                        session_id=self.session_id,
                    )

            risk = _compute_risk(findings, decision="ALLOW", verification="passed")
            return ProtectResult(
                decision="ALLOW",
                text=out,
                findings=findings,
                risk=risk,
                verification="passed",
                session_id=self.session_id,
            )
        except Exception:
            risk = _compute_risk([], decision="BLOCK", verification="failed")
            return ProtectResult(
                decision="BLOCK",
                text="",
                findings=[],
                risk=risk,
                verification="failed",
                session_id=self.session_id,
            )

    def restore(
        self,
        text: str,
        *,
        actor: str,
        purpose: str,
        allow: Optional[Iterable[str]] = None,
    ) -> str:
        """Selectively restore `[ENTITY_N]` tokens (deny-by-default)."""
        allow_set = set(allow) if allow is not None else set()

        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            entity = match.group(1)
            if entity not in allow_set:
                self._record_restore_audit(
                    actor=actor, purpose=purpose, entity=entity, token_id=token, outcome="denied"
                )
                return token
            val = self.vault.get(self.tenant, purpose, token)
            if val is None:
                self._record_restore_audit(
                    actor=actor, purpose=purpose, entity=entity, token_id=token, outcome="denied"
                )
                return token
            self._record_restore_audit(
                actor=actor, purpose=purpose, entity=entity, token_id=token, outcome="allowed"
            )
            return val

        return _TOKEN_PATTERN.sub(_replace, text)

    def _record_restore_audit(
        self,
        *,
        actor: str,
        purpose: str,
        entity: str,
        token_id: str,
        outcome: str,
    ) -> None:
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tenant": self.tenant,
            "actor": actor,
            "purpose": purpose,
            "entity": entity,
            "token_id": token_id,
            "outcome": outcome,
        }
        self.audit_events.append(event)
        if self._audit_logger is not None:
            self._audit_logger.log(
                decision=Decision.ALLOW if outcome == "allowed" else Decision.BLOCK,
                tool_name="privacy.restore",
                args={"entity": entity, "token_id": token_id, "purpose": purpose},
                reason=f"Restore {outcome} for actor '{actor}'",
                risk_level=RiskLevel.LOW if outcome == "allowed" else RiskLevel.MEDIUM,
                latency_us=0.0,
                agent_id=actor,
                metadata={"tenant": self.tenant, "outcome": outcome},
                event_type="privacy_restore",
            )

    def inspect_response(self, text: str, task: Optional[str] = None) -> ProtectResult:
        """Inspect model output: protect leaked PII/secrets and flag unknown `[ENTITY_N]` tokens."""
        res = self.protect(text, task=task, purpose="response")

        spoof_findings: List[Finding] = []
        for m in _TOKEN_PATTERN.finditer(text):
            tok = m.group(0)
            if not self.vault.has_token(self.tenant, tok):
                spoof_findings.append(
                    Finding(
                        entity="TOKEN_SPOOF",
                        start=m.start(),
                        end=m.end(),
                        action="flag",
                        confidence=1.0,
                        detector="vault_verifier",
                    )
                )

        if spoof_findings:
            combined = list(res.findings) + spoof_findings
            res.findings = combined
            res.risk = _compute_risk(
                combined,
                decision=res.decision,
                verification=res.verification,
                has_spoof=True,
            )

        return res
