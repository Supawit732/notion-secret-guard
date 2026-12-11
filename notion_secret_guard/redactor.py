"""Find and hide secrets in text before it is stored anywhere (e.g. Notion).

Standard library only. The public entry points are :func:`redact`,
:func:`redact_text` and :func:`contains_secrets`.

Findings never carry the secret itself: only its kind and position.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Iterable, List, NamedTuple, Optional, Pattern, Sequence, Tuple

DEFAULT_PLACEHOLDER = "[REDACTED]"


@dataclass(frozen=True)
class Finding:
    """One hidden secret. Holds the kind and where it was, never the value."""

    kind: str
    start: int
    end: int
    path: str = ""  # where in a Notion payload it was found (empty for plain text)

    def __repr__(self) -> str:  # explicit so a value can never leak via repr
        where = f" at {self.path}" if self.path else ""
        return f"Finding(kind={self.kind!r}, start={self.start}, end={self.end}{where})"


class RedactionResult(NamedTuple):
    text: str
    findings: List[Finding]

    @property
    def found(self) -> bool:
        return bool(self.findings)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def shannon_entropy(value: str) -> float:
    """Bits of entropy per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _looks_random(value: str, min_len: int = 16, min_entropy: float = 3.3) -> bool:
    """True for long, mixed, high-entropy strings such as keys and tokens."""
    if len(value) < min_len:
        return False
    has_digit = any(ch.isdigit() for ch in value)
    has_alpha = any(ch.isalpha() for ch in value)
    if not (has_digit and has_alpha):
        return False
    return shannon_entropy(value) >= min_entropy


# Values after "password:" that are clearly not a real password.
_NOT_A_VALUE = {
    "none", "null", "nil", "true", "false", "yes", "no", "required", "optional",
    "str", "string", "int", "bool", "any", "self", "redacted", "hidden",
    "changeme", "example", "your_password", "yourpassword", "password",
}


def _is_placeholder_value(value: str) -> bool:
    v = value.strip().rstrip("),;").strip("\"'`").strip()
    if not v:
        return True
    if v.lower() in _NOT_A_VALUE:
        return True
    if set(v) <= set("*x•.-_X"):  # ****, xxxx, ...
        return True
    if v[0] in "$<{[(%" or v.startswith(("os.environ", "os.getenv", "env(", "process.env")):
        return True  # ${VAR}, <your-password>, {{ secret }}, [REDACTED], env lookups
    return False


# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------
# Each rule: (kind, compiled regex, group to hide, optional validator).
# Group 0 hides the whole match. Validator gets the hidden value and the
# full match, and returns False to skip a match.

Validator = Callable[[str, "re.Match[str]"], bool]
Rule = Tuple[str, Pattern[str], int, Optional[Validator]]

_ASCII_VALUE = r"[!-~]"  # printable ASCII, no space
_NO_ALNUM_BEFORE = r"(?<![A-Za-z0-9_])"

_PASSWORD_KEYS = (
    r"(?:[A-Za-z0-9_.\-]*(?:password|passwd|passphrase|passcode)[A-Za-z0-9_\-]*"
    r"|pwd|pass"
    r"|รหัสผ่าน|พาสเวิร์ด|รหัส\s?pin)"
)

_SECRET_KEYS = (
    r"(?:[A-Za-z0-9_.\-]*(?:api[_\-]?key|apikey|secret|token|access[_\-]?key|"
    r"client[_\-]?secret|private[_\-]?key|credential|auth[_\-]?key)[A-Za-z0-9_\-]*"
    r"|คีย์|โทเคน|โทเค็น)"
)

_QUOTED_OR_BARE = r"(?:\"([^\"\n]{1,200})\"|'([^'\n]{1,200})'|(" + _ASCII_VALUE + r"{1,200}))"


def _password_value_ok(value: str, _m: "re.Match[str]") -> bool:
    return len(value) >= 3 and not _is_placeholder_value(value)


def _password_phrase_ok(value: str, _m: "re.Match[str]") -> bool:
    # "my password is hunter2" / "รหัสผ่านคือ Abc12345": only when the word
    # looks like a password (6+ chars with a digit or symbol), so ordinary
    # sentences such as "the password is required" stay as they are.
    value = value.rstrip(",;.")
    if len(value) < 6 or _is_placeholder_value(value):
        return False
    return any(ch.isdigit() for ch in value) or any(not ch.isalnum() for ch in value)


def _secret_value_ok(value: str, _m: "re.Match[str]") -> bool:
    return not _is_placeholder_value(value) and _looks_random(value, min_len=12, min_entropy=3.0)


_RULES: List[Rule] = [
    # Private key blocks (PEM / OpenSSH). An unterminated block is hidden to the end.
    ("private_key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
        r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|[\s\S]*\Z)"), 0, None),

    # Vendor tokens with a recognisable shape.
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), 0, None),
    ("openrouter_key", re.compile(r"\bsk-or-(?:v\d+-)?[A-Za-z0-9_\-]{20,}"), 0, None),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"), 0, None),
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"), 0, None),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})"), 0, None),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"), 0, None),
    ("slack_token", re.compile(r"\bxox[abposre]-[A-Za-z0-9\-]{10,}"), 0, None),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]+"), 0, None),
    ("discord_webhook", re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+"), 0, None),
    ("notion_token", re.compile(r"\b(?:secret_[A-Za-z0-9]{30,}|ntn_[A-Za-z0-9]{30,})"), 0, None),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"), 0, None),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35,}"), 0, None),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}"), 0, None),
    ("telegram_bot_token", re.compile(r"(?<![\d])\d{8,10}:AA[A-Za-z0-9_\-]{33}"), 0, None),
    ("discord_bot_token", re.compile(r"\b[MNO][A-Za-z\d_\-]{23,27}\.[A-Za-z\d_\-]{6}\.[A-Za-z\d_\-]{27,}"), 0, None),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}"), 0, None),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{16,}=*)"), 1, None),
    ("basic_auth", re.compile(r"(?i)\bbasic\s+([A-Za-z0-9+/]{16,}={0,2})"), 1, None),

    # Passwords inside connection strings: ssh://user:PASS@host, postgres://..., redis://...
    ("url_password", re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s@/]+)@"), 1, None),
    # sshpass -p 'PASS' ssh ...
    ("ssh_password", re.compile(r"\bsshpass\s+-p\s*(?:\"([^\"\n]+)\"|'([^'\n]+)'|(\S+))"), -1, None),
    # mysql -pPASS / mysql --password=PASS
    ("cli_password", re.compile(r"\b(?:mysql|mysqldump|mariadb)\b[^\n]*?\s-p([^\s\-][^\s]*)"), 1, None),

    # key = value / key: value / "key": "value" for password-like keys.
    ("password", re.compile(
        r"(?i)" + _NO_ALNUM_BEFORE + _PASSWORD_KEYS + r"[\"']?\s*(?:=>|[:=])\s*" + _QUOTED_OR_BARE),
        -1, _password_value_ok),
    # "my password is X" / "รหัสผ่านคือ X"
    ("password", re.compile(
        r"(?i)" + _NO_ALNUM_BEFORE + r"(?:password|passwd|รหัสผ่าน|พาสเวิร์ด)\s*(?:is|was|คือ|เป็น|:)?\s+(?:\"([^\"\n]+)\"|'([^'\n]+)'|("
        + _ASCII_VALUE + r"+))"), -1, _password_phrase_ok),
    ("password", re.compile(
        r"(?i)(?:รหัสผ่าน|พาสเวิร์ด)(?:คือ|เป็น)\s*(" + _ASCII_VALUE + r"+)"), 1, _password_phrase_ok),

    # key = value for secret/token/api key names, only when the value looks random.
    ("secret", re.compile(
        r"(?i)" + _NO_ALNUM_BEFORE + _SECRET_KEYS + r"[\"']?\s*(?:=>|[:=]|คือ|is)\s*" + _QUOTED_OR_BARE),
        -1, _secret_value_ok),
]

# A long random-looking string with "key/token/secret/password" just before it.
_KEYWORD_NEAR = re.compile(
    r"(?i)(?:api[\s_\-]?key|key|token|secret|password|passwd|credential|auth|คีย์|โทเคน|โทเค็น|รหัสผ่าน)")
# Not starting right after "/", "." or ":" so URL paths and Notion page ids
# inside links are not treated as keys.
_RANDOM_CANDIDATE = re.compile(r"(?<![A-Za-z0-9_\-+/=.:])[A-Za-z0-9_\-+=][A-Za-z0-9_\-+/=]{19,}(?![A-Za-z0-9_\-+/=])")
_NEAR_WINDOW = 40

_IPV4 = re.compile(
    r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d]|\.\d)")
_VERSION_BEFORE = re.compile(r"(?i)(?:\bv|version\s*|ver\.?\s*|เวอร์ชัน\s*)$")

_ALWAYS_ALLOWED_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
# Home and office network ranges (RFC 1918, link-local, carrier-grade NAT).
_PRIVATE_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")]


# --------------------------------------------------------------------------
# Core
# --------------------------------------------------------------------------

def _hidden_span(m: "re.Match[str]", group: int) -> Optional[Tuple[int, int, str]]:
    """Return (start, end, value) for the group to hide. -1 = first group that matched."""
    if group == -1:
        for g in range(1, (m.re.groups or 0) + 1):
            if m.group(g) is not None:
                return m.start(g), m.end(g), m.group(g)
        return None
    if m.group(group) is None:
        return None
    return m.start(group), m.end(group), m.group(group)


def _parse_allowlist(allow_ips: Iterable[str]):
    nets = []
    for item in allow_ips:
        try:
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            raise ValueError(f"allow_ips entry is not an IP or CIDR range: {item!r}") from None
    return nets


def _ip_allowed(ip: str, nets, redact_private_ips: bool) -> bool:
    if ip in _ALWAYS_ALLOWED_IPS:
        return True
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return True
    if not redact_private_ips and any(addr in net for net in _PRIVATE_NETS):
        return True
    return any(addr in net for net in nets)


def find_secrets(
    text: str,
    *,
    redact_ips: bool = True,
    allow_ips: Iterable[str] = (),
    redact_private_ips: bool = True,
    extra_patterns: Sequence[Tuple[str, "str | Pattern[str]"]] = (),
) -> List[Finding]:
    """Return the secrets in ``text`` (kind and position only), without changing it."""
    if not text:
        return []

    spans: List[Finding] = []

    rules = list(_RULES)
    for kind, pattern in extra_patterns:
        compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
        rules.append((kind, compiled, 0, None))

    for kind, regex, group, validator in rules:
        for m in regex.finditer(text):
            hit = _hidden_span(m, group)
            if hit is None:
                continue
            start, end, value = hit
            if validator is not None and not validator(value, m):
                continue
            if kind in ("password", "secret") and text[end:end + 1] not in ("\"", "'"):
                # a bare value: leave a trailing comma (and a sentence's full
                # stop) outside the placeholder
                strip = ",;." if validator is _password_phrase_ok else ",;"
                end = start + len(value.rstrip(strip))
            spans.append(Finding(kind, start, end))

    # Random-looking strings with a keyword shortly before them.
    for m in _RANDOM_CANDIDATE.finditer(text):
        value = m.group(0)
        if not _looks_random(value, min_len=20, min_entropy=3.5):
            continue
        window = text[max(0, m.start() - _NEAR_WINDOW): m.start()]
        if _KEYWORD_NEAR.search(window):
            spans.append(Finding("high_entropy_secret", m.start(), m.end()))

    if redact_ips:
        nets = _parse_allowlist(allow_ips)
        for m in _IPV4.finditer(text):
            ip = m.group(1)
            if _VERSION_BEFORE.search(text[max(0, m.start() - 12): m.start()]):
                continue
            if _ip_allowed(ip, nets, redact_private_ips):
                continue
            spans.append(Finding("ip_address", m.start(1), m.end(1)))

    return _merge(spans)


def _merge(spans: List[Finding]) -> List[Finding]:
    """Merge overlapping spans; the earliest, longest span names the kind."""
    spans.sort(key=lambda f: (f.start, -(f.end - f.start)))
    merged: List[Finding] = []
    for f in spans:
        if merged and f.start < merged[-1].end:
            last = merged[-1]
            if f.end > last.end:
                merged[-1] = Finding(last.kind, last.start, f.end, last.path)
            continue
        merged.append(f)
    return merged


def redact(
    text: str,
    *,
    placeholder: str = DEFAULT_PLACEHOLDER,
    redact_ips: bool = True,
    allow_ips: Iterable[str] = (),
    redact_private_ips: bool = True,
    extra_patterns: Sequence[Tuple[str, "str | Pattern[str]"]] = (),
) -> RedactionResult:
    """Hide secrets in ``text``.

    Returns ``(clean_text, findings)``. ``placeholder`` may contain ``{kind}``,
    e.g. ``"[ซ่อนไว้:{kind}]"``. Finding positions refer to the original text.
    """
    if not isinstance(text, str):
        raise TypeError(f"redact() expects str, got {type(text).__name__}")
    findings = find_secrets(
        text,
        redact_ips=redact_ips,
        allow_ips=allow_ips,
        redact_private_ips=redact_private_ips,
        extra_patterns=extra_patterns,
    )
    if not findings:
        return RedactionResult(text, [])
    out = []
    pos = 0
    for f in findings:
        out.append(text[pos:f.start])
        out.append(placeholder.format(kind=f.kind) if "{kind}" in placeholder else placeholder)
        pos = f.end
    out.append(text[pos:])
    return RedactionResult("".join(out), findings)


def redact_text(text: str, **options) -> str:
    """Like :func:`redact` but returns only the cleaned text. Handy for any bot."""
    return redact(text, **options).text


def contains_secrets(text: str, **options) -> bool:
    """True if ``text`` holds anything :func:`redact` would hide."""
    options.pop("placeholder", None)
    return bool(find_secrets(text, **options))
