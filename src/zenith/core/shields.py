"""Built-in Autonomous Threat Shield for Zenith.

Provides deterministic, zero-dependency, out-of-the-box protection against:
1. DLP & Secret Exfiltration (API keys, private keys, JWTs, DB URIs, SSNs, Credit Cards, PAN, Aadhaar)
2. Path Traversal & Sensitive File Access (.., .env, .ssh, id_rsa, /etc/shadow, SAM)
3. SSRF & Cloud Metadata Endpoints (169.254.169.254, metadata.google.internal, loopback, non-global IPs)
4. Command Chaining & Destructive SQL Injection (; && || $(), DROP, TRUNCATE, ALTER, INTO OUTFILE)
5. Obfuscation & Evasion Defense (Zero-width chars, Base64/Base64url/Base32, Hex, \\x/\\u escapes, HTML entities)

Honest limitations (NOT detected by this layer):
- Strong encryption (e.g. AES/PGP ciphertexts) or steganography.
- Secrets split across multiple separate tool calls.
- DNS rebinding without network-level egress filtering.
"""

import base64
import hashlib
import hmac
import html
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
    ("Indian PAN Card", re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b")),
    ("Indian IFSC Code", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")),
    (
        "Indian UPI ID",
        re.compile(
            r"(?<![a-zA-Z0-9._-])[a-zA-Z0-9._-]{2,128}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|jupiteraxis)\b"
        ),
    ),
    ("Indian Mobile Number", re.compile(r"(?i)(?:mobile|phone|tel|contact|\+91)[\s:-]*(?:\+91[\s-]?)?[6-9]\d{9}\b")),
]

# Candidate regexes for checksum-verified identifiers
_CC_CANDIDATE_REGEX = re.compile(
    r"\b(?:"
    r"4(?:[ -]*?\d){12}(?:(?:[ -]*?\d){3})?(?:(?:[ -]*?\d){3})?"
    r"|(?:5[1-5]\d{2}|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)(?:[ -]*?\d){12}"
    r"|3[47](?:[ -]*?\d){13}"
    r"|(?:6011|64[4-9]\d|65\d{2})(?:[ -]*?\d){12,15}"
    r"|(?:30[0-5]|3095|36\d|38\d|39\d)(?:[ -]*?\d){11,16}"
    r"|35(?:2[89]|[3-8]\d)(?:[ -]*?\d){12,15}"
    r"|62(?:[ -]*?\d){14,17}"
    r"|(?:5018|5020|5038|5893|6304|6759|676[1-3])(?:[ -]*?\d){8,15}"
    r"|(?:60|65|81|82)(?:[ -]*?\d){14}"
    r"|508(?:[ -]*?\d){13}"
    r")\b"
)
_AADHAAR_CANDIDATE_REGEX = re.compile(r"\b[2-9]\d{3}(?:[ -]?\d{4}){2}\b")
_GSTIN_CANDIDATE_REGEX = re.compile(r"\b[0-3][0-9][A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b")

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
    r"`[^`]*(?:;|\|\||&&|\$\(|\|\s*(?:sh|bash|curl|wget|nc|rm))[^`]*`|"
    r"`(?:id|whoami|uname|printenv|cat|curl|wget|nc|sh|bash)(?:\s[^`]*)?`|\$\([^\)]+\)|"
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
_ZERO_WIDTH_CHARS = re.compile(r"[\u200b\u200c\u200d\ufeff\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_ESCAPED_ZERO_WIDTH = re.compile(r"\\u(?:200[b-f]|202[a-e]|206[6-9]|feff)", re.IGNORECASE)
_BASE64_CANDIDATE_REGEX = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_BASE32_CANDIDATE_REGEX = re.compile(r"\b[A-Z2-7]{16,}={0,6}\b")
_HEX_CANDIDATE_REGEX = re.compile(r"\b(?:0x)?([0-9a-fA-F]{16,})\b")
_ESCAPE_SEQ_REGEX = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _extract_ascii_digits(text: str) -> str:
    clean = text.replace(" ", "").replace("-", "")
    if clean.isascii() and clean.isdigit():
        return clean
    return "".join(c for c in text if "0" <= c <= "9")


def verhoeff_verify(num_str: str) -> bool:
    """Validate 12-digit Aadhaar number using the Verhoeff checksum."""
    clean = _extract_ascii_digits(num_str)
    if len(clean) != 12 or clean[0] < "2":
        return False
    c = 0
    for i, ch in enumerate(reversed(clean)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


_GSTIN_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_verify(gstin: str) -> bool:
    """Validate 15-character Indian GSTIN mod-36 check digit."""
    if len(gstin) != 15:
        return False
    total = 0
    for idx, ch in enumerate(gstin[:14]):
        code_point = _GSTIN_CHARS.find(ch)
        if code_point < 0:
            return False
        factor = 1 if idx % 2 == 0 else 2
        product = code_point * factor
        total += (product // 36) + (product % 36)
    check_code = (36 - (total % 36)) % 36
    return _GSTIN_CHARS[check_code] == gstin[14]


def luhn_verify(card_str: str) -> bool:
    """Validate numeric string using the Luhn checksum algorithm."""
    clean = _extract_ascii_digits(card_str)
    if not (13 <= len(clean) <= 19):
        return False
    if len(set(clean)) == 1:
        return False

    checksum = 0
    for i, ch in enumerate(reversed(clean)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


_HOMOGLYPH_TABLE = str.maketrans(
    {
        # Cyrillic uppercase/lowercase lookalikes
        "\u0410": "A", "\u0430": "a",  # А, а
        "\u0412": "B", "\u0432": "b",  # В, в
        "\u0421": "C", "\u0441": "c",  # С, с
        "\u0415": "E", "\u0435": "e",  # Е, е
        "\u041d": "H", "\u043d": "h",  # Н, н
        "\u0406": "I", "\u0456": "i",  # І, і
        "\u0408": "J", "\u0458": "j",  # Ј, ј
        "\u041a": "K", "\u043a": "k",  # К, к
        "\u041c": "M", "\u043c": "m",  # М, м
        "\u041e": "O", "\u043e": "o",  # О, о
        "\u0420": "P", "\u0440": "p",  # Р, р
        "\u0405": "S", "\u0455": "s",  # Ѕ, ѕ
        "\u0422": "T", "\u0442": "t",  # Т, т
        "\u0425": "X", "\u0445": "x",  # Х, х
        "\u0423": "Y", "\u0443": "y",  # У, у
        # Greek uppercase/lowercase lookalikes
        "\u0391": "A", "\u03b1": "a",  # Α, α
        "\u0392": "B",                  # Β
        "\u0395": "E", "\u03b5": "e",  # Ε, ε
        "\u0396": "Z",                  # Ζ
        "\u0397": "H",                  # Η
        "\u0399": "I", "\u03b9": "i",  # Ι, ι
        "\u039a": "K", "\u03ba": "k",  # Κ, κ
        "\u039c": "M",                  # Μ
        "\u039d": "N",                  # Ν
        "\u039f": "O", "\u03bf": "o",  # Ο, ο
        "\u03a1": "P", "\u03c1": "p",  # Ρ, ρ
        "\u03a4": "T", "\u03c4": "t",  # Τ, τ
        "\u03a5": "Y", "\u03c5": "y",  # Υ, υ
        "\u03a7": "X", "\u03c7": "x",  # Χ, χ
    }
)


def normalize_text(text: str) -> str:
    """Normalize text against zero-width characters, Unicode homoglyphs, and multi-pass URL encoding."""
    if not isinstance(text, str):
        return str(text)

    # 1. Strip zero-width and invisible control characters (both unicode and escaped)
    normalized = _ZERO_WIDTH_CHARS.sub("", text)
    normalized = _ESCAPED_ZERO_WIDTH.sub("", normalized)

    # 2. NFKC Unicode normalization (converts fullwidth dots, lookalikes, etc.)
    normalized = unicodedata.normalize("NFKC", normalized)
    if not normalized.isascii():
        normalized = normalized.translate(_HOMOGLYPH_TABLE)

    # 3. Multi-pass URL decoding (up to 3 iterations to unwrap double-encoding)
    for _ in range(3):
        decoded = urllib.parse.unquote(normalized)
        if decoded == normalized:
            break
        normalized = decoded

    # 4. Strip null bytes and control chars (anti-evasion)
    normalized = normalized.replace("\x00", "").replace("%00", "")
    return normalized


def _decode_escape_sequences(text: str) -> Optional[str]:
    if "\\x" not in text and "\\u" not in text:
        return None
    decoded = _ESCAPE_SEQ_REGEX.sub(
        lambda m: chr(int(m.group(1) or m.group(2), 16)),
        text,
    )
    return decoded if decoded != text else None


_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _is_mostly_printable(decoded: str) -> bool:
    if not decoded:
        return False
    if decoded.isascii():
        ctrl = len(_ASCII_CTRL_RE.findall(decoded))
        return ((len(decoded) - ctrl) / len(decoded)) >= 0.75
    printable = sum(1 for c in decoded if c != "\ufffd" and (c.isprintable() or c in "\r\n\t"))
    return (printable / len(decoded)) >= 0.75


def extract_encoded_payloads(
    text: str,
    max_depth: int = 2,
    *,
    _budget: Optional[List[int]] = None,
    _seen_raw: Optional[Set[Tuple[str, str]]] = None,
) -> List[Tuple[str, str]]:
    """Extract and recursively decode Base64/Base64url/Base32/Hex/escape/HTML payloads within CPU/memory budget."""
    if max_depth <= 0 or not text:
        return []

    budget = _budget if _budget is not None else [512 * 1024]  # 512 KB total decoded budget
    if budget[0] <= 0:
        return []

    seen_raw = _seen_raw if _seen_raw is not None else set()
    decoded_results: List[Tuple[str, str]] = []

    # Process in 64 KB overlapping windows so >64 KB padding never hides encoded payloads
    win_size = 65536
    step = 60000
    windows = [text] if len(text) <= win_size else [text[i : i + win_size] for i in range(0, len(text), step)]

    for chunk in windows:
        if budget[0] <= 0:
            break

        # 0a. \xNN and \uNNNN escape sequences
        esc = _decode_escape_sequences(chunk)
        if esc is not None and len(esc) <= budget[0]:
            budget[0] -= len(esc)
            decoded_results.append(("Escapes", esc))
            if max_depth > 1:
                decoded_results.extend(extract_encoded_payloads(esc, max_depth - 1, _budget=budget))

        # 0b. HTML entities
        if "&" in chunk and ";" in chunk:
            unescaped = html.unescape(chunk)
            if unescaped != chunk and len(unescaped) <= budget[0]:
                budget[0] -= len(unescaped)
                decoded_results.append(("HTML", unescaped))
                if max_depth > 1:
                    decoded_results.extend(extract_encoded_payloads(unescaped, max_depth - 1, _budget=budget))

        # 1. Base64 / Base64url (also check whitespace-stripped form for wrapped PEM/MIME blobs)
        search_targets = [chunk]
        if any(ws in chunk for ws in ("\n", "\r", "\t")):
            search_targets.append(re.sub(r"[\r\n\t ]+", "", chunk))

        for target in search_targets:
            for m in _BASE64_CANDIDATE_REGEX.finditer(target):
                raw_b64 = m.group(0)
                if ("b64", raw_b64) in seen_raw or len(raw_b64) < 16 or len(raw_b64) > 65536:
                    continue
                seen_raw.add(("b64", raw_b64))
                try:
                    pad = (-len(raw_b64)) % 4
                    padded = raw_b64 + ("=" * pad)
                    if "-" in padded or "_" in padded:
                        raw_bytes = base64.urlsafe_b64decode(padded)
                    else:
                        raw_bytes = base64.b64decode(padded, validate=True)
                    if len(raw_bytes) >= 8 and len(raw_bytes) <= budget[0]:
                        decoded = raw_bytes.decode("utf-8", errors="replace")
                        if _is_mostly_printable(decoded):
                            budget[0] -= len(raw_bytes)
                            decoded_results.append(("Base64", decoded))
                            if max_depth > 1:
                                decoded_results.extend(
                                    extract_encoded_payloads(decoded, max_depth - 1, _budget=budget)
                                )
                except Exception:
                    pass

        # 2. Base32 candidates
        for m in _BASE32_CANDIDATE_REGEX.finditer(chunk):
            raw_b32 = m.group(0)
            if len(raw_b32) > 65536 or ("b32", raw_b32) in seen_raw:
                continue
            seen_raw.add(("b32", raw_b32))
            try:
                pad = (-len(raw_b32)) % 8
                raw_bytes = base64.b32decode(raw_b32 + ("=" * pad), casefold=False)
                if len(raw_bytes) >= 8 and len(raw_bytes) <= budget[0]:
                    decoded = raw_bytes.decode("utf-8", errors="replace")
                    if _is_mostly_printable(decoded):
                        budget[0] -= len(raw_bytes)
                        decoded_results.append(("Base32", decoded))
                        if max_depth > 1:
                            decoded_results.extend(
                                extract_encoded_payloads(decoded, max_depth - 1, _budget=budget)
                            )
            except Exception:
                pass

        # 3. Hex candidates
        for m in _HEX_CANDIDATE_REGEX.finditer(chunk):
            hex_str = m.group(1)
            if len(hex_str) % 2 == 0 and 16 <= len(hex_str) <= 65536 and ("hex", hex_str) not in seen_raw:
                seen_raw.add(("hex", hex_str))
                try:
                    raw_bytes = bytes.fromhex(hex_str)
                    if len(raw_bytes) >= 8 and len(raw_bytes) <= budget[0]:
                        decoded = raw_bytes.decode("utf-8", errors="replace")
                        if _is_mostly_printable(decoded):
                            budget[0] -= len(raw_bytes)
                            decoded_results.append(("Hex", decoded))
                            if max_depth > 1:
                                decoded_results.extend(
                                    extract_encoded_payloads(decoded, max_depth - 1, _budget=budget, _seen_raw=seen_raw)
                                )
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


class _InspectionLimitError(Exception):
    """Raised when argument nesting depth or total inspected byte size exceeds configured limits."""


class AutonomousThreatShield:
    """Zero-dependency threat shield inspecting tool arguments with obfuscation defense.

    Run `zenith bench-latency` to measure local evaluation overhead.
    """

    def __init__(
        self,
        enabled: bool = True,
        *,
        resolve_dns: bool = False,
        airgapped: bool = False,
        max_inspect_bytes: int = 1_048_576,
        max_depth: int = 10,
    ):
        self.enabled = enabled
        self.resolve_dns = resolve_dns and not airgapped
        self.airgapped = airgapped
        self.max_inspect_bytes = max_inspect_bytes
        self.max_depth = max_depth

    def inspect_arguments(self, args: Dict[str, Any], *, tool_shields: Any = None) -> Optional[ThreatDetection]:
        """Recursively scan arguments for DLP secrets, SSRF, path traversal, injections, and encoded evasion."""
        if not self.enabled or not args:
            return None

        # Extract all leaf strings and nested JSON strings (fail closed on limit breach)
        strings_to_check: List[Tuple[str, str]] = []  # (field_path, raw_value)
        budget = [self.max_inspect_bytes]
        try:
            self._extract_strings(args, "", strings_to_check, depth=0, budget=budget)
        except _InspectionLimitError as e:
            return ThreatDetection(
                category="Inspection limit exceeded",
                description=f"Argument inspection limit exceeded: {e}",
                matched_value="[LIMIT_EXCEEDED]",
                field_path="args",
            )

        for path, raw_val in strings_to_check:
            norm_val = normalize_text(raw_val)

            # 1. Direct Inspection
            threat = self._evaluate_string(norm_val, path, raw_val, tool_shields=tool_shields)
            if threat:
                return threat

            # 2. Obfuscation Defense: Inspect Base64, Base32, Hex, escapes, HTML decoded payloads
            if self._is_shield_active(tool_shields, "obfuscation", path):
                encoded_payloads = extract_encoded_payloads(raw_val, max_depth=2)
                seen_decoded: Set[str] = set()
                for enc_type, decoded_text in encoded_payloads:
                    if decoded_text in seen_decoded:
                        continue
                    seen_decoded.add(decoded_text)
                    norm_decoded = normalize_text(decoded_text)
                    sub_threat = self._evaluate_string(
                        norm_decoded, f"{path}[{enc_type}]", decoded_text, tool_shields=tool_shields
                    )
                    if sub_threat:
                        return ThreatDetection(
                            category=f"Obfuscated {sub_threat.category}",
                            description=f"Obfuscated ({enc_type}) {sub_threat.description}",
                            matched_value=raw_val[:80],
                            field_path=sub_threat.field_path or path,
                        )

        return None

    @staticmethod
    def _is_shield_active(tool_shields: Any, shield_name: str, path: str) -> bool:
        if tool_shields is None:
            return True
        cfg = getattr(tool_shields, shield_name, True)
        if isinstance(cfg, bool):
            return cfg
        if not getattr(cfg, "enabled", True):
            return False
        fields = getattr(cfg, "fields", None)
        if fields is None:
            return True
        # Match against top-level or leaf field name in path (ignoring [json]/[idx]/(key) suffixes)
        clean_path = path.split("[", 1)[0].split("(", 1)[0]
        parts = [p for p in clean_path.split(".") if p]
        return any(p in fields for p in parts)

    def _evaluate_string(
        self,
        norm_val: str,
        path: str,
        raw_preview: str,
        *,
        tool_shields: Any = None,
    ) -> Optional[ThreatDetection]:
        """Evaluate a normalized string against the 4 core threat shields."""
        # 1. Path Traversal & Sensitive File Shield
        if self._is_shield_active(tool_shields, "path", path):
            traversal_hit = self._check_path_traversal(norm_val)
            if traversal_hit:
                return ThreatDetection(
                    category="Path Traversal",
                    description=f"Forbidden path traversal / sensitive file access in '{path}': {traversal_hit}",
                    matched_value=raw_preview[:80],
                    field_path=path,
                )

        # 2. DLP & Secret Exfiltration Shield
        if self._is_shield_active(tool_shields, "dlp", path):
            dlp_hit = self._check_dlp(norm_val)
            if dlp_hit:
                return ThreatDetection(
                    category="DLP Exfiltration",
                    description=f"Sensitive secret/credential detected in '{path}': {dlp_hit}",
                    matched_value=raw_preview[:80],
                    field_path=path,
                )

        # 3. SSRF & Cloud Metadata Shield
        if self._is_shield_active(tool_shields, "ssrf", path):
            ssrf_hit = self._check_ssrf(norm_val)
            if ssrf_hit:
                return ThreatDetection(
                    category="SSRF / Cloud Metadata",
                    description=f"Restricted network target in '{path}': {ssrf_hit}",
                    matched_value=raw_preview[:80],
                    field_path=path,
                )

        # 4. Command Injection & Destructive SQL Shield
        if self._is_shield_active(tool_shields, "injection", path):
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
        self,
        data: Any,
        current_path: str,
        out: List[Tuple[str, str]],
        depth: int,
        budget: Optional[List[int]] = None,
    ) -> None:
        """Walk data structures up to max_depth levels deep, failing closed if depth or byte limits are exceeded."""
        if depth > self.max_depth:
            raise _InspectionLimitError(
                f"Nesting depth {depth} exceeds maximum limit of {self.max_depth} at '{current_path}'."
            )

        if isinstance(data, (bytes, bytearray)):
            data = bytes(data).decode("utf-8", errors="replace")

        if isinstance(data, str):
            if budget is not None:
                budget[0] -= len(data)
                if budget[0] < 0:
                    raise _InspectionLimitError(
                        f"Total inspected size exceeds {self.max_inspect_bytes} byte limit at '{current_path}'."
                    )
            out.append((current_path, data))
            s = data.strip()
            if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
                try:
                    nested = json.loads(s)
                    self._extract_strings(nested, f"{current_path}[json]", out, depth + 1, budget=budget)
                except _InspectionLimitError:
                    raise
                except Exception:
                    pass
        elif isinstance(data, dict):
            for k, v in data.items():
                p = f"{current_path}.{k}" if current_path else str(k)
                k_str = str(k)
                if budget is not None:
                    budget[0] -= len(k_str)
                    if budget[0] < 0:
                        raise _InspectionLimitError(
                            f"Total inspected size exceeds {self.max_inspect_bytes} byte limit at '{p}'."
                        )
                out.append((f"{p}(key)", k_str))
                self._extract_strings(v, p, out, depth + 1, budget=budget)
        elif isinstance(data, (list, tuple, set)):
            for idx, item in enumerate(data):
                p = f"{current_path}[{idx}]"
                self._extract_strings(item, p, out, depth + 1, budget=budget)

    def _check_dlp(self, text: str) -> Optional[str]:
        """Check for API keys, private keys, JWTs, DB credentials, and checksum-verified PII."""
        has_at = "@" in text
        for label, pattern in _PATTERNS_SECRETS:
            if not has_at and label in ("Indian UPI ID", "Database URI with Credentials"):
                continue
            if pattern.search(text):
                return label

        # Aadhaar candidates with Verhoeff checksum
        for match in _AADHAAR_CANDIDATE_REGEX.finditer(text):
            if verhoeff_verify(match.group(0)):
                return "Indian Aadhaar Number"

        # GSTIN candidates with mod-36 checksum
        for match in _GSTIN_CANDIDATE_REGEX.finditer(text):
            if gstin_verify(match.group(0)):
                return "Indian GSTIN"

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
