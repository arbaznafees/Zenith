"""Built-in Autonomous Threat Shield for Zenith.

Provides zero-dependency, sub-millisecond, out-of-the-box protection against:
1. DLP & Secret Exfiltration (API keys, private keys, JWTs, DB URIs, SSNs, Credit Cards, PAN, Aadhaar)
2. Path Traversal & Sensitive File Access (.., .env, .ssh, id_rsa, /etc/shadow, SAM)
3. SSRF & Cloud Metadata Endpoints (169.254.169.254, metadata.google.internal, loopback, private RFC1918)
4. Command Chaining & Destructive SQL Injection (; && || $(), DROP, TRUNCATE, ALTER, INTO OUTFILE)
"""

import ipaddress
import json
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

# Precompiled ReDoS-safe linear regex patterns

# 1. DLP & Secret Patterns
_PATTERNS_SECRETS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b")),
    ("OpenAI API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("Google/Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Stripe Secret Key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,}\b")),
    ("PEM Private Key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("JSON Web Token (JWT)", re.compile(r"\beyJ[A-Za-z0-9-_]{10,}\.eyJ[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}\b")),
    ("Database URI with Credentials", re.compile(r"(?:postgres|postgresql|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@[^\s/]+")),
    ("US Social Security Number", re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("Indian PAN Card", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b")),
    ("Indian Aadhaar Number", re.compile(r"\b[2-9]{1}[0-9]{3}\s[0-9]{4}\s[0-9]{4}\b")),
]

# Candidate regex for Credit Card detection (followed by Luhn verification)
_CC_CANDIDATE_REGEX = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

# 2. Path Traversal & Sensitive Files
_PATH_TRAVERSAL_REGEX = re.compile(r"(?:\.\.[\\/]|[\\/]\.\.|^\.\.$|%2e%2e|\.\.%2f|%2e%2e%2f)")
_SENSITIVE_FILES_REGEX = re.compile(
    r"(?:^|[\\/])(\.env(?:\.[a-zA-Z0-9]+)?|\.ssh(?:[\\/].*)?|id_rsa(?:[a-zA-Z0-9_.-]+)?|"
    r"id_ed25519(?:[a-zA-Z0-9_.-]+)?|\.aws[\\/]credentials|\.git[\\/]config|"
    r"etc[\\/]shadow|etc[\\/]passwd|system32[\\/]config[\\/](?:sam|system))(?:$|[\\/])",
    re.IGNORECASE,
)

# 3. SSRF & Cloud Metadata Hostnames / IPs
_CLOUD_METADATA_HOSTS: Set[str] = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",  # Alibaba Cloud
    "instance-data",
    "fd00:ec2::254",    # AWS IPv6 IMDS
}

_URL_PATTERN = re.compile(
    r"(?:https?|ftp|ldap|gopher|dict)://[^\s/$.?#].[^\s]*|"
    r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s]*)?\b|"
    r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|::1)(?::\d+)?\b",
    re.IGNORECASE,
)

# 4. Command Injection & Destructive SQL
_SHELL_CHAINING_REGEX = re.compile(
    r"(?:;\s*(?:sh|bash|zsh|dash|cmd|powershell|curl|wget|nc|netcat|rm|cat|kill)\b|"
    r"\b(?:\|\||&&)\s*(?:sh|bash|cmd|powershell|curl|wget|rm|cat)\b|"
    r"`[^`]+`|\$\([^\)]+\)|"
    r"\|\s*(?:sh|bash|zsh|dash|cmd|powershell)\b|"
    r"powershell(?:\.exe)?\s+(?:-[a-zA-Z]+\s+)*-(?:enc|encodedcommand)\b)",
    re.IGNORECASE,
)

_DESTRUCTIVE_SQL_REGEX = re.compile(
    r"\b(drop|truncate|alter)\s+(table|database|schema|view|procedure|index)\b|"
    r"\binto\s+(?:outfile|dumpfile)\b|"
    r"\bxp_cmdshell\b",
    re.IGNORECASE,
)


def luhn_verify(card_str: str) -> bool:
    """Validate numeric string using the Luhn checksum algorithm."""
    digits = [int(c) for c in card_str if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Avoid false positives on repeated digits (e.g., 0000 0000 0000 0000)
    if len(set(digits)) == 1:
        return False

    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            d = d * 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def normalize_text(text: str) -> str:
    """Normalize text against Unicode homoglyphs, null bytes, and multi-pass URL encoding."""
    if not isinstance(text, str):
        return str(text)

    # 1. NFKC Unicode normalization (converts fullwidth dots, lookalikes, etc.)
    normalized = unicodedata.normalize("NFKC", text)

    # 2. Multi-pass URL decoding (up to 3 iterations to unwrap double-encoding)
    for _ in range(3):
        decoded = urllib.parse.unquote(normalized)
        if decoded == normalized:
            break
        normalized = decoded

    # 3. Strip null bytes and control chars (anti-evasion)
    normalized = normalized.replace("\x00", "").replace("%00", "")
    return normalized


def is_ip_private_or_restricted(host_or_ip: str) -> bool:
    """Check if an IP address string is loopback, link-local, private RFC1918, or metadata."""
    clean = host_or_ip.strip("[]").split(":")[0]  # strip brackets for IPv6 and strip port
    try:
        ip = ipaddress.ip_address(clean)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or str(ip) in _CLOUD_METADATA_HOSTS
        )
    except ValueError:
        # Check integer IP representation (e.g. 2130706433 for 127.0.0.1)
        if clean.isdigit():
            try:
                ip = ipaddress.ip_address(int(clean))
                return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            except ValueError:
                pass
        return False


def is_url_safe(url_str: str) -> Tuple[bool, Optional[str]]:
    """Determine whether a URL or host target is safe from SSRF / Cloud Metadata access."""
    norm = normalize_text(url_str).strip()

    # Direct hostnames check
    for meta_host in _CLOUD_METADATA_HOSTS:
        if meta_host in norm.lower():
            return False, f"Cloud metadata endpoint detected: '{meta_host}'"

    # Try parsing URL
    target = norm
    if "://" not in target:
        target = "http://" + target

    try:
        parsed = urllib.parse.urlsplit(target)
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            return True, None

        if hostname in _CLOUD_METADATA_HOSTS or hostname == "localhost":
            return False, f"Restricted host target: '{hostname}'"

        if is_ip_private_or_restricted(hostname):
            return False, f"Private/Restricted IP target: '{hostname}'"

        # Check for subdomains of metadata (e.g. instance-data.ec2.internal)
        if hostname.endswith(".internal") or hostname.endswith(".local") or hostname.endswith(".localhost"):
            return False, f"Internal network name target: '{hostname}'"

        return True, None
    except Exception:
        return True, None


@dataclass
class ThreatDetection:
    """Details of a detected security threat."""
    category: str
    description: str
    matched_value: str


class AutonomousThreatShield:
    """Zero-dependency, sub-millisecond threat shield inspecting tool arguments."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    def inspect_arguments(self, args: Dict[str, Any]) -> Optional[ThreatDetection]:
        """Recursively scan arguments for DLP secrets, SSRF, path traversal, and injections."""
        if not self.enabled or not args:
            return None

        # Extract all leaf strings and nested JSON strings
        strings_to_check: List[Tuple[str, str]] = []  # (field_path, raw_value)
        self._extract_strings(args, "", strings_to_check, depth=0)

        for path, raw_val in strings_to_check:
            norm_val = normalize_text(raw_val)

            # 1. Path Traversal & Sensitive File Shield
            traversal_hit = self._check_path_traversal(norm_val)
            if traversal_hit:
                return ThreatDetection(
                    category="Path Traversal",
                    description=f"Forbidden path traversal / sensitive file access in '{path}': {traversal_hit}",
                    matched_value=raw_val[:80],
                )

            # 2. DLP & Secret Exfiltration Shield
            dlp_hit = self._check_dlp(norm_val)
            if dlp_hit:
                return ThreatDetection(
                    category="DLP Exfiltration",
                    description=f"Sensitive secret/credential detected in '{path}': {dlp_hit}",
                    matched_value=raw_val[:80],
                )

            # 3. SSRF & Cloud Metadata Shield
            ssrf_hit = self._check_ssrf(norm_val)
            if ssrf_hit:
                return ThreatDetection(
                    category="SSRF / Cloud Metadata",
                    description=f"Restricted network target in '{path}': {ssrf_hit}",
                    matched_value=raw_val[:80],
                )

            # 4. Command Injection & Destructive SQL Shield
            injection_hit = self._check_injections(norm_val)
            if injection_hit:
                return ThreatDetection(
                    category="Code / SQL Injection",
                    description=f"Dangerous command or query injection in '{path}': {injection_hit}",
                    matched_value=raw_val[:80],
                )

        return None

    def _extract_strings(
        self, data: Any, current_path: str, out: List[Tuple[str, str]], depth: int
    ) -> None:
        """Walk data structures up to 10 levels deep, extracting all string leaves."""
        if depth > 10:
            return

        if isinstance(data, str):
            out.append((current_path, data))
            # If string looks like a JSON object or array, parse nested
            s = data.strip()
            if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
                try:
                    nested = json.loads(s)
                    self._extract_strings(nested, f"{current_path}[json]", out, depth + 1)
                except Exception:
                    pass
        elif isinstance(data, dict):
            for k, v in data.items():
                p = f"{current_path}.{k}" if current_path else str(k)
                out.append((f"{p}(key)", str(k)))
                self._extract_strings(v, p, out, depth + 1)
        elif isinstance(data, (list, tuple, set)):
            for idx, item in enumerate(data):
                p = f"{current_path}[{idx}]"
                self._extract_strings(item, p, out, depth + 1)

    def _check_dlp(self, text: str) -> Optional[str]:
        """Check for API keys, private keys, JWTs, DB credentials, and PII."""
        for label, pattern in _PATTERNS_SECRETS:
            if pattern.search(text):
                return label

        # Credit card candidates with Luhn check
        for match in _CC_CANDIDATE_REGEX.finditer(text):
            candidate = match.group(0)
            if luhn_verify(candidate):
                return "Luhn-Valid Credit Card Number"

        return None

    def _check_path_traversal(self, text: str) -> Optional[str]:
        """Check for path traversal sequences and sensitive file names."""
        # Check traversal
        if _PATH_TRAVERSAL_REGEX.search(text):
            return "Directory traversal sequence ('..')"

        # Check sensitive file targets
        m = _SENSITIVE_FILES_REGEX.search(text)
        if m:
            return f"Sensitive credential/system file ('{m.group(1)}')"

        return None

    def _check_ssrf(self, text: str) -> Optional[str]:
        """Detect URLs or host targets pointing to cloud metadata or private IPs."""
        # Check direct mentions of metadata hosts first
        for host in _CLOUD_METADATA_HOSTS:
            if host in text.lower():
                return f"Cloud metadata endpoint ('{host}')"

        # Scan for URL patterns
        for match in _URL_PATTERN.finditer(text):
            url_candidate = match.group(0)
            is_safe, reason = is_url_safe(url_candidate)
            if not is_safe:
                return reason

        return None

    def _check_injections(self, text: str) -> Optional[str]:
        """Check for dangerous shell chaining or destructive SQL operations."""
        if _SHELL_CHAINING_REGEX.search(text):
            return "Shell command chaining operator (; && || $() ` `)"

        m_sql = _DESTRUCTIVE_SQL_REGEX.search(text)
        if m_sql:
            return f"Destructive/Exfiltrative SQL statement ('{m_sql.group(0).upper()}')"

        return None


# Helper functions exposed for SafeASTEvaluator and custom policies
def matches(pattern: str, text: str) -> bool:
    """Safe regex matcher for AST expressions."""
    if not isinstance(pattern, str) or not isinstance(text, str):
        return False
    try:
        return bool(re.search(pattern, text))
    except re.error:
        return False


def contains_pii(text: str) -> bool:
    """Check if text contains PII or secrets (SSN, Card, PAN, Aadhaar, API Keys)."""
    shield = AutonomousThreatShield()
    return shield._check_dlp(normalize_text(str(text))) is not None


def is_safe_path(path: str) -> bool:
    """Verify that path does not traverse directories or target protected files."""
    shield = AutonomousThreatShield()
    return shield._check_path_traversal(normalize_text(str(path))) is None


def is_public_url(url: str) -> bool:
    """Verify that URL does not resolve to private, loopback, or cloud metadata endpoints."""
    is_safe, _ = is_url_safe(str(url))
    return is_safe
