"""Built-in Autonomous Threat Shield for Zenith.

Provides zero-dependency, sub-millisecond, out-of-the-box protection against:
1. DLP & Secret Exfiltration (API keys, private keys, JWTs, DB URIs, SSNs, Credit Cards, PAN, Aadhaar)
2. Path Traversal & Sensitive File Access (.., .env, .ssh, id_rsa, /etc/shadow, SAM)
3. SSRF & Cloud Metadata Endpoints (169.254.169.254, metadata.google.internal, loopback, private RFC1918)
4. Command Chaining & Destructive SQL Injection (; && || $(), DROP, TRUNCATE, ALTER, INTO OUTFILE)
5. Obfuscation & Evasion Defense (Zero-width characters, recursive Base64 and Hex decoded payloads)
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple, Union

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

_WILDCARD_DNS_SUFFIXES: Tuple[str, ...] = (
    "nip.io",
    "sslip.io",
    "xip.io",
    "localtest.me",
    "lvh.me",
)

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")

_URL_PATTERN = re.compile(
    r"(?:https?|ftp|ldap|gopher|dict)://[^\s/$.?#].[^\s]*|"
    r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s]*)?\b|"
    r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|::1)(?::\d+)?\b",
    re.IGNORECASE,
)

# 4. Command Injection & Destructive SQL
_SHELL_CHAINING_REGEX = re.compile(
    r"(?:(?:;|\|\||&&)\s*(?:sh|bash|zsh|dash|cmd|powershell|curl|wget|nc|netcat|rm|cat|kill)\b|"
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

# 5. Obfuscation & Encoding Patterns
_ZERO_WIDTH_CHARS = re.compile(r"[\u200b\u200c\u200d\ufeff\u200e\u200f\u202a-\u202e]")
_ESCAPED_ZERO_WIDTH = re.compile(r"\\u(?:200[b-e]|202[a-e]|feff)", re.IGNORECASE)
_BASE64_CANDIDATE_REGEX = re.compile(r"(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_HEX_CANDIDATE_REGEX = re.compile(r"\b(?:0x)?([0-9a-fA-F]{16,})\b")


def luhn_verify(card_str: str) -> bool:
    """Validate numeric string using the Luhn checksum algorithm."""
    digits = [int(c) for c in card_str if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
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
    """Normalize text against zero-width characters, Unicode homoglyphs, and multi-pass URL encoding."""
    if not isinstance(text, str):
        return str(text)

    # 1. Strip zero-width and invisible control characters (both unicode and escaped)
    normalized = _ZERO_WIDTH_CHARS.sub("", text)
    normalized = _ESCAPED_ZERO_WIDTH.sub("", normalized)

    # 2. NFKC Unicode normalization (converts fullwidth dots, lookalikes, etc.)
    normalized = unicodedata.normalize("NFKC", normalized)

    # 3. Multi-pass URL decoding (up to 3 iterations to unwrap double-encoding)
    for _ in range(3):
        decoded = urllib.parse.unquote(normalized)
        if decoded == normalized:
            break
        normalized = decoded

    # 4. Strip null bytes and control chars (anti-evasion)
    normalized = normalized.replace("\x00", "").replace("%00", "")
    return normalized


def extract_encoded_payloads(text: str, max_depth: int = 2) -> List[Tuple[str, str]]:
    """Extract and recursively decode Base64 and Hex candidate strings (depth <= 2, length <= 64KB)."""
    if max_depth <= 0 or not text or len(text) > 65536:
        return []

    decoded_results: List[Tuple[str, str]] = []

    # 1. Inspect Base64 candidates
    for m in _BASE64_CANDIDATE_REGEX.finditer(text):
        raw_b64 = m.group(0)
        if 16 <= len(raw_b64) <= 65536:
            try:
                raw_bytes = base64.b64decode(raw_b64, validate=True)
                if len(raw_bytes) >= 8:
                    decoded = raw_bytes.decode("utf-8", errors="replace")
                    # Must contain mostly printable characters to filter out random binary noise
                    printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
                    if printable / len(decoded) >= 0.75:
                        decoded_results.append(("Base64", decoded))
                        if max_depth > 1:
                            decoded_results.extend(extract_encoded_payloads(decoded, max_depth - 1))
            except Exception:
                pass

    # 2. Inspect Hex candidates
    for m in _HEX_CANDIDATE_REGEX.finditer(text):
        hex_str = m.group(1)
        if len(hex_str) % 2 == 0 and 16 <= len(hex_str) <= 65536:
            try:
                raw_bytes = bytes.fromhex(hex_str)
                if len(raw_bytes) >= 8:
                    decoded = raw_bytes.decode("utf-8", errors="replace")
                    printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
                    if printable / len(decoded) >= 0.75:
                        decoded_results.append(("Hex", decoded))
                        if max_depth > 1:
                            decoded_results.extend(extract_encoded_payloads(decoded, max_depth - 1))
            except Exception:
                pass

    return decoded_results


def _parse_legacy_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parse IPv4 in decimal, hex (0x7f000001), octal (0177.0.0.1), or short (127.1) forms."""
    if not host:
        return None
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    nums: List[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.lower().startswith("0x"):
                val = int(part, 16)
            elif part.startswith("0") and len(part) > 1 and all(c in "01234567" for c in part[1:]):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)

    try:
        if len(nums) == 1:
            addr_int = nums[0]
            if addr_int > 0xFFFFFFFF:
                return None
            return ipaddress.IPv4Address(addr_int)
        if len(nums) == 2:
            if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
                return None
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        if len(nums) == 3:
            if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
                return None
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        if any(x > 0xFF for x in nums):
            return None
        return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
    except ValueError:
        return None


def _is_non_global_ip(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Return True if IP (or its IPv4-mapped counterpart) is not globally routable."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or str(ip) in _CLOUD_METADATA_HOSTS
    )


def is_ip_private_or_restricted(host_or_ip: str) -> bool:
    """Check if an IP address string (IPv4, legacy IPv4, or IPv6) is non-global or restricted."""
    clean = host_or_ip.strip().strip("[]").rstrip(".")
    # Strip IPv6 zone ID if present (e.g. fe80::1%eth0)
    if "%" in clean:
        clean = clean.split("%", 1)[0]

    # Try standard IPv4/IPv6 first (never split on ':'!)
    try:
        ip = ipaddress.ip_address(clean)
        return _is_non_global_ip(ip)
    except ValueError:
        pass

    # Try legacy IPv4 forms (0x7f000001, 0177.0.0.1, 127.1, 2130706433)
    legacy_ip = _parse_legacy_ipv4(clean)
    if legacy_ip is not None:
        return _is_non_global_ip(legacy_ip)

    # Strip port only when it's host:port (not IPv6)
    if clean.count(":") == 1:
        host_only = clean.split(":", 1)[0]
        try:
            return _is_non_global_ip(ipaddress.ip_address(host_only))
        except ValueError:
            legacy_ip = _parse_legacy_ipv4(host_only)
            if legacy_ip is not None:
                return _is_non_global_ip(legacy_ip)

    return False


def is_url_safe(url_str: str, *, resolve_dns: bool = False, airgapped: bool = False) -> Tuple[bool, Optional[str]]:
    """Determine whether a URL or host target is safe from SSRF / Cloud Metadata access.

    Note: DNS rebinding cannot be prevented at the argument-inspection layer alone;
    production deployments should also enforce network-level egress filtering.
    """
    norm = normalize_text(url_str).strip()

    # Direct hostnames check
    for meta_host in _CLOUD_METADATA_HOSTS:
        if meta_host in norm.lower():
            return False, f"Cloud metadata endpoint detected: '{meta_host}'"

    target = norm
    if "://" not in target:
        target = "http://" + target

    try:
        parsed = urllib.parse.urlsplit(target)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            return True, None

        if hostname in _CLOUD_METADATA_HOSTS or hostname == "localhost":
            return False, f"Restricted host target: '{hostname}'"

        if any(hostname == s or hostname.endswith("." + s) for s in _WILDCARD_DNS_SUFFIXES):
            return False, f"Blocked wildcard-DNS host target: '{hostname}'"

        if is_ip_private_or_restricted(hostname):
            return False, f"Private/Restricted IP target: '{hostname}'"

        if hostname.endswith(".internal") or hostname.endswith(".local") or hostname.endswith(".localhost"):
            return False, f"Internal network name target: '{hostname}'"

        if resolve_dns and not airgapped:
            import socket

            old_timeout = socket.getdefaulttimeout()
            try:
                socket.setdefaulttimeout(0.5)
                infos = socket.getaddrinfo(hostname, None)
                for info in infos:
                    addr_str = str(info[4][0])
                    if is_ip_private_or_restricted(addr_str):
                        return False, f"DNS resolution returned non-global IP '{addr_str}' for '{hostname}'"
            except OSError:
                pass
            finally:
                socket.setdefaulttimeout(old_timeout)

        return True, None
    except Exception:
        return True, None


@dataclass
class ThreatDetection:
    """Details of a detected security threat."""
    category: str
    description: str
    matched_value: str
    field_path: str = ""


def _hmac_tag(value: str, key: Optional[str]) -> str:
    if not key:
        return "[REDACTED]"
    digest = hmac.new(key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    return f"[REDACTED:hmac={digest}]"


def mask_dlp_secrets(text: str, key: Optional[str] = None) -> str:
    """Mask any DLP secret patterns or Luhn-valid credit cards inside arbitrary text."""
    if not text:
        return text
    masked = text
    for _label, pattern in _PATTERNS_SECRETS:
        masked = pattern.sub(lambda m: _hmac_tag(m.group(0), key), masked)

    def _cc_sub(m: re.Match[str]) -> str:
        val = m.group(0)
        if luhn_verify(val):
            return _hmac_tag(val, key)
        return val

    masked = _CC_CANDIDATE_REGEX.sub(_cc_sub, masked)
    return masked


class AutonomousThreatShield:
    """Zero-dependency, sub-millisecond threat shield inspecting tool arguments with obfuscation defense."""

    def __init__(self, enabled: bool = True, *, resolve_dns: bool = False, airgapped: bool = False):
        self.enabled = enabled
        self.resolve_dns = resolve_dns and not airgapped
        self.airgapped = airgapped

    def inspect_arguments(self, args: Dict[str, Any]) -> Optional[ThreatDetection]:
        """Recursively scan arguments for DLP secrets, SSRF, path traversal, injections, and encoded evasion."""
        if not self.enabled or not args:
            return None

        # Extract all leaf strings and nested JSON strings
        strings_to_check: List[Tuple[str, str]] = []  # (field_path, raw_value)
        self._extract_strings(args, "", strings_to_check, depth=0)

        for path, raw_val in strings_to_check:
            norm_val = normalize_text(raw_val)

            # 1. Direct Inspection
            threat = self._evaluate_string(norm_val, path, raw_val)
            if threat:
                return threat

            # 2. Obfuscation Defense: Inspect Base64 and Hex decoded payloads
            encoded_payloads = extract_encoded_payloads(raw_val, max_depth=2)
            for enc_type, decoded_text in encoded_payloads:
                norm_decoded = normalize_text(decoded_text)
                sub_threat = self._evaluate_string(norm_decoded, f"{path}[{enc_type}]", decoded_text)
                if sub_threat:
                    return ThreatDetection(
                        category=f"Obfuscated {sub_threat.category}",
                        description=f"Obfuscated ({enc_type}) {sub_threat.description}",
                        matched_value=raw_val[:80],
                        field_path=sub_threat.field_path or path,
                    )

        return None

    def _evaluate_string(self, norm_val: str, path: str, raw_preview: str) -> Optional[ThreatDetection]:
        """Evaluate a normalized string against the 4 core threat shields."""
        # 1. Path Traversal & Sensitive File Shield
        traversal_hit = self._check_path_traversal(norm_val)
        if traversal_hit:
            return ThreatDetection(
                category="Path Traversal",
                description=f"Forbidden path traversal / sensitive file access in '{path}': {traversal_hit}",
                matched_value=raw_preview[:80],
                field_path=path,
            )

        # 2. DLP & Secret Exfiltration Shield
        dlp_hit = self._check_dlp(norm_val)
        if dlp_hit:
            return ThreatDetection(
                category="DLP Exfiltration",
                description=f"Sensitive secret/credential detected in '{path}': {dlp_hit}",
                matched_value=raw_preview[:80],
                field_path=path,
            )

        # 3. SSRF & Cloud Metadata Shield
        ssrf_hit = self._check_ssrf(norm_val)
        if ssrf_hit:
            return ThreatDetection(
                category="SSRF / Cloud Metadata",
                description=f"Restricted network target in '{path}': {ssrf_hit}",
                matched_value=raw_preview[:80],
                field_path=path,
            )

        # 4. Command Injection & Destructive SQL Shield
        injection_hit = self._check_injections(norm_val)
        if injection_hit:
            return ThreatDetection(
                category="Code / SQL Injection",
                description=f"Dangerous command or query injection in '{path}': {injection_hit}",
                matched_value=raw_preview[:80],
                field_path=path,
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
        if _PATH_TRAVERSAL_REGEX.search(text):
            return "Directory traversal sequence ('..')"

        m = _SENSITIVE_FILES_REGEX.search(text)
        if m:
            return f"Sensitive credential/system file ('{m.group(1)}')"

        return None

    def _check_ssrf(self, text: str) -> Optional[str]:
        """Detect URLs or host targets pointing to cloud metadata or private IPs."""
        for host in _CLOUD_METADATA_HOSTS:
            if host in text.lower():
                return f"Cloud metadata endpoint ('{host}')"

        for match in _URL_PATTERN.finditer(text):
            url_candidate = match.group(0)
            is_safe, reason = is_url_safe(
                url_candidate, resolve_dns=self.resolve_dns, airgapped=self.airgapped
            )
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
