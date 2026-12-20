"""Built-in pure-Python PII/secret detectors and overlap resolution for zenith.privacy.

Security properties enforced:
- Deterministic span detection and overlap resolution (longest span wins, then entity priority).
- Reuses Zenith's checksum-verified Aadhaar (Verhoeff), GSTIN (mod-36), Credit Card (Luhn),
  and valid PAN holder-type patterns to minimize false positives.
- Context-gated weak-format Indian IDs (no public checksums exist for these three formats):
  * VOTER_ID (EPIC): 3 letters + 7 digits (optional space/hyphen); requires voter/EPIC context
    within `context_window` (default 60 chars).
  * DRIVING_LICENCE: 2-letter state code + 2-digit RTO + 4-digit year + 7-digit serial
    (with optional spaces/hyphens); matches either a strong Sarathi state/year/serial pattern
    or a weaker variant with DL/licence context within `context_window`.
  * BANK_ACCOUNT: 9-18 digits (no public checksum); requires account/a-c/acct context within
    `context_window`, with confidence boosted when an IFSC code appears within 160 chars.
- Optional Presidio adapter degrades gracefully when `presidio-analyzer` is not installed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Protocol, Tuple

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


_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
_INDIAN_MOBILE_RE = re.compile(r"(?:\+91[\s-]?|(?<!\d)91[\s-])?[6-9]\d{4}[\s-]?\d{5}\b")
_E164_PHONE_RE = re.compile(r"(?<!\w)\+[1-9]\d{6,14}\b")
_PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b")
_IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
_UPI_RE = re.compile(
    r"(?<![a-zA-Z0-9._-])[a-zA-Z0-9._-]{2,128}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|jupiteraxis)\b"
)
_VOTER_ID_RE = re.compile(r"\b[A-Za-z]{3}[\s-]?[0-9]{7}\b")
_VOTER_CONTEXT_RE = re.compile(r"(?i)\b(?:voter[\s_-]?id|epic|elector(?:al)?|election[\s_-]?id|voter\s+card)\b")

_INDIAN_DL_STATES = frozenset(
    {
        "AN", "AP", "AR", "AS", "BR", "CG", "CH", "DD", "DL", "DN",
        "GA", "GJ", "HP", "HR", "JH", "JK", "KA", "KL", "LA", "LD",
        "MH", "ML", "MN", "MP", "MZ", "NL", "OD", "OR", "PB", "PY",
        "RJ", "SK", "TN", "TR", "TS", "UK", "UP", "WB",
    }
)
_DRIVING_LICENCE_RE = re.compile(r"\b([A-Za-z]{2})[\s-]?(\d{2})[\s-]?((?:19|20)\d{2})[\s-]?(\d{6,7})\b")
_DL_CONTEXT_RE = re.compile(
    r"(?i)\b(?:driving[\s_-]?licen[cs]e|driver'?s?[\s_-]?licen[cs]e|dl[\s_-]?(?:no|number|num)?|licen[cs]e[\s_-]?no|rto)\b"
)

_BANK_ACCOUNT_RE = re.compile(r"\b\d{9,18}\b")
_BANK_CONTEXT_RE = re.compile(
    r"(?i)\b(?:bank[\s_-]?account|savings[\s_-]?account|current[\s_-]?account|account[\s_-]?(?:no|number|num)?|acct[\s_-]?(?:no|number)?|a/c)\b"
)

_ENTITY_PRIORITY: Dict[str, int] = {
    "API_SECRET": 100,
    "AADHAAR": 90,
    "CREDIT_CARD": 85,
    "GSTIN": 80,
    "PAN": 75,
    "DRIVING_LICENCE": 72,
    "VOTER_ID": 71,
    "EMAIL": 70,
    "BANK_ACCOUNT": 68,
    "UPI_ID": 65,
    "PHONE": 60,
    "IFSC": 55,
    "PERSON": 50,
}


class BuiltinRegexDetector:
    """Pure-Python detector for PII, financial identifiers, and API secrets."""

    name = "builtin"

    def __init__(self, context_window: int = 60) -> None:
        self.context_window = max(0, context_window)

    def _has_context(
        self, text: str, start: int, end: int, pattern: re.Pattern[str], window: Optional[int] = None
    ) -> bool:
        win = self.context_window if window is None else window
        lo = max(0, start - win)
        hi = min(len(text), end + win)
        return bool(pattern.search(text[lo:hi]))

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
        ifsc_matches = list(_IFSC_RE.finditer(text))
        for m in ifsc_matches:
            spans.append(Span(entity="IFSC", start=m.start(), end=m.end(), confidence=0.90, detector=self.name))

        # 10. Voter ID (EPIC) - context-gated (no public checksum)
        for m in _VOTER_ID_RE.finditer(text):
            if self._has_context(text, m.start(), m.end(), _VOTER_CONTEXT_RE):
                spans.append(Span(entity="VOTER_ID", start=m.start(), end=m.end(), confidence=0.85, detector=self.name))

        # 11. Driving Licence - strong Sarathi state+year+7-digit match OR context-gated
        for m in _DRIVING_LICENCE_RE.finditer(text):
            state = m.group(1).upper()
            serial = m.group(4)
            strong_sarathi = state in _INDIAN_DL_STATES and len(serial) == 7
            if strong_sarathi or self._has_context(text, m.start(), m.end(), _DL_CONTEXT_RE):
                conf = 0.90 if strong_sarathi else 0.82
                spans.append(
                    Span(entity="DRIVING_LICENCE", start=m.start(), end=m.end(), confidence=conf, detector=self.name)
                )

        # 12. Bank Account (9-18 digits, no public checksum) - context-gated + IFSC proximity boost
        for m in _BANK_ACCOUNT_RE.finditer(text):
            if self._has_context(text, m.start(), m.end(), _BANK_CONTEXT_RE):
                near_ifsc = any(
                    abs(im.start() - m.end()) <= 160 or abs(m.start() - im.end()) <= 160
                    for im in ifsc_matches
                )
                conf = 0.93 if near_ifsc else 0.78
                spans.append(
                    Span(entity="BANK_ACCOUNT", start=m.start(), end=m.end(), confidence=conf, detector=self.name)
                )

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
