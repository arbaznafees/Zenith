"""Built-in pure-Python PII/secret detectors and overlap resolution for zenith.privacy.

Security properties enforced:
- Deterministic span detection and overlap resolution (longest span wins, then entity priority).
- Reuses Zenith's checksum-verified Aadhaar (Verhoeff), GSTIN (mod-36), Credit Card (Luhn),
  and valid PAN holder-type patterns to minimize false positives.
- Optional Presidio adapter degrades gracefully when `presidio-analyzer` is not installed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Protocol, Tuple

from zenith.core.shields import (
    _AADHAAR_CANDIDATE_REGEX,
    _CC_CANDIDATE_REGEX,
    _GSTIN_CANDIDATE_REGEX,
    _PATTERNS_SECRETS,
    gstin_verify,
    luhn_verify,
    verhoeff_verify,
)


@dataclass(frozen=True)
class Span:
    """A detected sensitive span in text (used internally before redaction/tokenisation)."""

    entity: str
    start: int
    end: int
    confidence: float = 1.0
    detector: str = "builtin"


class Detector(Protocol):
    """Protocol for pluggable PII/secret detectors."""

    name: str

    def detect(self, text: str) -> List[Span]:
        """Return detected spans in `text`."""
        ...


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_INDIAN_MOBILE_RE = re.compile(r"(?:\+91[\s-]?|(?<!\d)91[\s-])?[6-9]\d{4}[\s-]?\d{5}\b")
_E164_PHONE_RE = re.compile(r"(?<!\w)\+[1-9]\d{6,14}\b")
_PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b")
_IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
_UPI_RE = re.compile(
    r"\b[a-zA-Z0-9._-]{2,}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|jupiteraxis)\b"
)

_ENTITY_PRIORITY: Dict[str, int] = {
    "API_SECRET": 100,
    "AADHAAR": 90,
    "CREDIT_CARD": 85,
    "GSTIN": 80,
    "PAN": 75,
    "EMAIL": 70,
    "UPI_ID": 65,
    "PHONE": 60,
    "IFSC": 55,
    "PERSON": 50,
}


class BuiltinRegexDetector:
    """Pure-Python detector for PII, financial identifiers, and API secrets."""

    name = "builtin"

    def detect(self, text: str) -> List[Span]:
        spans: List[Span] = []

        # 1. API secrets & credentials (from AutonomousThreatShield)
        for label, pattern in _PATTERNS_SECRETS:
            if label in ("Indian PAN Card", "Indian IFSC Code", "Indian UPI ID", "Indian Mobile Number"):
                continue
            for m in pattern.finditer(text):
                spans.append(
                    Span(entity="API_SECRET", start=m.start(), end=m.end(), confidence=0.98, detector=self.name)
                )

        # 2. Aadhaar (Verhoeff verified)
        for m in _AADHAAR_CANDIDATE_REGEX.finditer(text):
            if verhoeff_verify(m.group(0)):
                spans.append(Span(entity="AADHAAR", start=m.start(), end=m.end(), confidence=0.99, detector=self.name))

        # 3. Credit card (Luhn verified)
        for m in _CC_CANDIDATE_REGEX.finditer(text):
            if luhn_verify(m.group(0)):
                spans.append(
                    Span(entity="CREDIT_CARD", start=m.start(), end=m.end(), confidence=0.95, detector=self.name)
                )

        # 4. GSTIN (mod-36 verified)
        for m in _GSTIN_CANDIDATE_REGEX.finditer(text):
            if gstin_verify(m.group(0)):
                spans.append(Span(entity="GSTIN", start=m.start(), end=m.end(), confidence=0.95, detector=self.name))

        # 5. PAN (valid 4th holder letter)
        for m in _PAN_RE.finditer(text):
            spans.append(Span(entity="PAN", start=m.start(), end=m.end(), confidence=0.95, detector=self.name))

        # 6. Email (beats UPI_ID when domain has a dot)
        for m in _EMAIL_RE.finditer(text):
            spans.append(Span(entity="EMAIL", start=m.start(), end=m.end(), confidence=0.99, detector=self.name))

        # 7. UPI ID
        for m in _UPI_RE.finditer(text):
            spans.append(Span(entity="UPI_ID", start=m.start(), end=m.end(), confidence=0.90, detector=self.name))

        # 8. Phone (Indian mobile + E.164)
        for m in _INDIAN_MOBILE_RE.finditer(text):
            spans.append(Span(entity="PHONE", start=m.start(), end=m.end(), confidence=0.90, detector=self.name))
        for m in _E164_PHONE_RE.finditer(text):
            spans.append(Span(entity="PHONE", start=m.start(), end=m.end(), confidence=0.85, detector=self.name))

        # 9. IFSC
        for m in _IFSC_RE.finditer(text):
            spans.append(Span(entity="IFSC", start=m.start(), end=m.end(), confidence=0.90, detector=self.name))

        return spans


class CustomTermsDetector:
    """Deterministic dictionary detector (case-insensitive, word-boundary) requiring no NER model."""

    name = "custom_terms"

    def __init__(self, custom_terms: Dict[str, List[str]]) -> None:
        self._compiled: List[Tuple[str, re.Pattern[str]]] = []
        for entity, terms in custom_terms.items():
            clean_terms = sorted({t.strip() for t in terms if t and t.strip()}, key=len, reverse=True)
            if clean_terms:
                joined = "|".join(re.escape(t) for t in clean_terms)
                self._compiled.append((entity, re.compile(rf"(?i)\b(?:{joined})\b")))

    def detect(self, text: str) -> List[Span]:
        spans: List[Span] = []
        for entity, pat in self._compiled:
            for m in pat.finditer(text):
                spans.append(Span(entity=entity, start=m.start(), end=m.end(), confidence=0.99, detector=self.name))
        return spans


class PresidioDetector:
    """Optional Microsoft Presidio NER adapter (requires `pip install zenith-ai[privacy]`)."""

    name = "presidio"

    def __init__(self, language: str = "en") -> None:
        try:
            from presidio_analyzer import AnalyzerEngine  # type: ignore[import-not-found]
        except ImportError as e:
            raise ImportError(
                "PresidioDetector requires 'presidio-analyzer'. Install with: pip install zenith-ai[privacy]"
            ) from e
        self._analyzer = AnalyzerEngine()
        self._language = language

    def detect(self, text: str) -> List[Span]:
        results = self._analyzer.analyze(text=text, language=self._language)
        return [
            Span(
                entity=str(r.entity_type),
                start=int(r.start),
                end=int(r.end),
                confidence=float(r.score),
                detector=self.name,
            )
            for r in results
        ]


def resolve_overlaps(spans: List[Span]) -> List[Span]:
    """Resolve overlapping spans deterministically: longest span wins, then entity priority."""
    ordered = sorted(
        spans,
        key=lambda s: (-(s.end - s.start), -_ENTITY_PRIORITY.get(s.entity, 10), s.start),
    )
    accepted: List[Span] = []
    for candidate in ordered:
        if candidate.end <= candidate.start:
            continue
        if any(not (candidate.end <= a.start or candidate.start >= a.end) for a in accepted):
            continue
        accepted.append(candidate)
    return sorted(accepted, key=lambda s: s.start)
