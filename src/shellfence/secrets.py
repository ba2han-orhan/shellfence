"""Deterministic secret and PII detection with checksum validation and redaction."""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass

PII_KINDS = frozenset({"IBAN", "PAYMENT_CARD", "TR_NATIONAL_ID"})


@dataclass(frozen=True)
class Finding:
    kind: str
    severity: str
    start: int
    end: int
    preview: str


# Boundaries are ASCII look-arounds, not \b: "_" or a non-ASCII letter next to a key must not hide it.
# Quantifiers have no upper bound: providers keep making keys longer, and a cap turns into a miss.
_L = r"(?<![A-Za-z0-9])"
_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", "critical", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])")),
    (
        "AWS_SECRET_KEY",
        "critical",
        re.compile(r"(?i:aws_?secret_?(?:access_?)?key)[\"']?\s{0,4}[=:]\s{0,4}[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
    ),
    ("GITHUB_TOKEN", "critical", re.compile(_L + r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("GITHUB_FINE_PAT", "critical", re.compile(_L + r"github_pat_[A-Za-z0-9_]{22,}")),
    ("ANTHROPIC_KEY", "critical", re.compile(_L + r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("STRIPE_LIVE_KEY", "critical", re.compile(_L + r"[sr]k_live_[A-Za-z0-9]{20,}")),
    ("OPENAI_KEY", "high", re.compile(_L + r"sk-(?:proj-)?[A-Za-z0-9_-]{24,}")),
    ("SLACK_TOKEN", "high", re.compile(_L + r"(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{16,}")),
    ("GOOGLE_API_KEY", "high", re.compile(_L + r"AIza[0-9A-Za-z_-]{35}")),
    ("GITLAB_TOKEN", "high", re.compile(_L + r"glpat-[A-Za-z0-9_-]{20,}")),
    ("NPM_TOKEN", "high", re.compile(_L + r"npm_[A-Za-z0-9]{36,}")),
    ("PYPI_TOKEN", "high", re.compile(_L + r"pypi-AgE[A-Za-z0-9_-]{40,}")),
    ("HUGGINGFACE_TOKEN", "high", re.compile(_L + r"hf_[A-Za-z0-9]{30,}")),
    ("TELEGRAM_BOT_TOKEN", "high", re.compile(r"(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_-]{33}")),
    ("SENDGRID_KEY", "high", re.compile(_L + r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}")),
    ("DIGITALOCEAN_TOKEN", "high", re.compile(_L + r"do[opr]_v1_[0-9a-f]{64}")),
    ("URL_PASSWORD", "medium", re.compile(r"(?<=://)[^\s/:@\"'<>${}]{1,64}:([^\s/:@\"'<>${}]{6,128})@")),
    (
        "PASSWORD_ASSIGNMENT",
        "medium",
        re.compile(r"(?i:password|passwd|api_?key|secret|token)[\"']?\s{0,4}[=:]\s{0,4}[\"']?([A-Za-z0-9!#%&*+/=@^_.~-]{12,})"),
    ),
]

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY(?: BLOCK)?-----")
_PEM_BODY_RE = re.compile(r"[A-Za-z0-9+/=\s\\]*")
_DOTTED_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+")
_IBAN_START_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z]{2})[0-9]{2}")
_TR_ID_CANDIDATE_RE = re.compile(r"(?<![0-9])([1-9][0-9]{10})(?![0-9])")
_CARD_CANDIDATE_RE = re.compile(
    r"(?<![0-9])((?:[2-6][0-9]{3}|9792)([ -]?)[0-9]{4}\2[0-9]{4}\2[0-9]{4}|3[47][0-9]{2}([ -]?)[0-9]{6}\3[0-9]{5})(?![0-9])"
)
_IBAN_LENGTHS = {
    k: int(v)
    for k, v in (
        x.split(":")
        for x in (
            "AD:24 AE:23 AL:28 AT:20 AZ:28 BA:20 BE:16 BG:22 BH:22 BI:27 BR:29 BY:28 CH:21 CR:22 CY:28 CZ:24 DE:22 DJ:27 "
            "DK:18 DO:28 EE:20 EG:29 ES:24 FI:18 FK:18 FO:18 FR:27 GB:22 GE:22 GI:23 GL:18 GR:27 GT:28 HR:21 HU:28 IE:22 "
            "IL:23 IQ:23 IS:26 IT:27 JO:30 KW:30 KZ:20 LB:28 LC:32 LI:21 LT:20 LU:20 LV:21 LY:25 MC:27 MD:24 ME:22 MK:19 "
            "MN:20 MR:27 MT:31 MU:30 NI:28 NL:18 NO:15 OM:23 PK:24 PL:28 PS:29 PT:25 QA:29 RO:24 RS:22 RU:33 SA:24 SC:31 "
            "SD:18 SE:24 SI:19 SK:24 SM:27 SO:23 ST:25 SV:28 TL:23 TN:24 TR:26 UA:29 VA:22 VG:24 XK:20"
        ).split()
    )
}


def is_valid_iban(raw: str) -> bool:
    """Validate IBAN structure and ISO 13616 MOD-97 checksum."""
    cleaned = raw.replace(" ", "").replace("-", "").upper()
    if not (15 <= len(cleaned) <= 34) or not cleaned.isascii():
        return False
    if not (cleaned[:2].isalpha() and cleaned[2:4].isdigit() and cleaned[4:].isalnum()):
        return False
    digits = "".join(str(int(ch, 36)) for ch in cleaned[4:] + cleaned[:4])
    return int(digits) % 97 == 1


def is_valid_tr_national_id(digits: str) -> bool:
    """Validate 11-digit Turkish National ID (TCKN) checksum."""
    if len(digits) != 11 or not digits.isascii() or not digits.isdigit() or digits[0] == "0":
        return False
    nums = [int(c) for c in digits]
    odd_sum = sum(nums[0:9:2])
    even_sum = sum(nums[1:8:2])
    d10 = ((odd_sum * 7) - even_sum) % 10
    d11 = sum(nums[:10]) % 10
    return nums[9] == d10 and nums[10] == d11


def is_valid_luhn(raw: str) -> bool:
    """Validate payment card candidate with Luhn algorithm (15-16 digits)."""
    digits = re.sub(r"[ -]", "", raw)
    if not (15 <= len(digits) <= 16) or not digits.isascii() or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _is_card(raw: str) -> bool:
    digits = re.sub(r"[ -]", "", raw)
    if digits[0] == "2" and not 2221 <= int(digits[:4]) <= 2720:
        return False
    return is_valid_luhn(digits)


def _preview(kind: str, value: str) -> str:
    """Show enough to locate the value, never enough to reconstruct it."""
    if kind in PII_KINDS:
        return "***" + value[-2:]
    return value[:4] + "***"


def _iban_end(text: str, start: int, length: int) -> int:
    """End offset of an IBAN of the given length allowing single separators, or -1."""
    count, i, n = 0, start, len(text)
    while i < n and count < length:
        ch = text[i]
        if ch.isascii() and ch.isalnum():
            count += 1
        elif ch not in " -" or text[i - 1] in " -":
            return -1
        i += 1
    if count < length or (i < n and text[i].isascii() and text[i].isalnum()):
        return -1
    return i


def _candidates(text: str):
    """Yield (kind, severity, start, end) in priority order."""
    no_end = False
    pos = 0
    while True:
        m = _PEM_BEGIN_RE.search(text, pos)
        if not m:
            break
        s, e = m.span()
        end = -1 if no_end else text.find("-----END ", e)
        if end < 0:
            no_end = True
            body = _PEM_BODY_RE.match(text, e)
            e = body.end() if body else e
        else:
            close = text.find("-----", end + 9)
            e = close + 5 if close >= 0 else len(text)
        yield "PEM_PRIVATE_KEY", "critical", s, e
        pos = e

    for kind, severity, pat in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            value = m.group(1) if pat.groups else m.group(0)
            if kind in ("OPENAI_KEY", "PASSWORD_ASSIGNMENT"):
                # Kebab-case names and plain words are not keys.
                if not (re.search(r"[0-9]", value) and re.search(r"[A-Za-z]", value)):
                    continue
            s, e = m.span(1) if pat.groups else m.span()
            yield kind, severity, s, e

    for m in _DOTTED_RE.finditer(text):
        start = m.start()
        parts = m.group(0).split(".")
        for a, b, c in zip(parts, parts[1:], parts[2:]):
            at = a.find("eyJ")
            if at >= 0 and len(a) - at >= 13 and b.startswith("eyJ") and len(b) >= 13 and len(c) >= 10:
                yield "JWT_TOKEN", "medium", start + at, start + len(a) + len(b) + len(c) + 2
            start += len(a) + 1

    for m in _IBAN_START_RE.finditer(text):
        length = _IBAN_LENGTHS.get(m.group(1).upper())
        end = _iban_end(text, m.start(), length) if length else -1
        if end > 0 and is_valid_iban(text[m.start() : end]):
            yield "IBAN", "high", m.start(), end

    for m in _CARD_CANDIDATE_RE.finditer(text):
        if _is_card(m.group(1)):
            yield "PAYMENT_CARD", "high", m.start(), m.end()

    for m in _TR_ID_CANDIDATE_RE.finditer(text):
        if is_valid_tr_national_id(m.group(1)):
            yield "TR_NATIONAL_ID", "high", m.start(), m.end()


def scan_text(text: str) -> list[Finding]:
    """Scan text for API keys, private keys, and checksum-verified PII."""
    findings: list[Finding] = []
    starts: list[int] = []  # non-overlapping spans, kept sorted
    ends: list[int] = []
    for kind, severity, s, e in _candidates(text):
        k = bisect_right(starts, s)
        if (k and ends[k - 1] > s) or (k < len(starts) and starts[k] < e):
            continue
        starts.insert(k, s)
        ends.insert(k, e)
        findings.append(Finding(kind=kind, severity=severity, start=s, end=e, preview=_preview(kind, text[s:e])))
    findings.sort(key=lambda f: f.start)
    return findings


def blocking_findings(text: str) -> list[Finding]:
    """Live credentials that must not appear in a command or a written file."""
    return [f for f in scan_text(text) if f.severity in ("critical", "high") and f.kind not in PII_KINDS]


def decode_bytes(data: bytes) -> str:
    """Decode file content, including UTF-16/32 that would otherwise hide secrets behind NUL bytes."""
    for bom, enc in (
        (b"\xff\xfe\x00\x00", "utf-32"),
        (b"\x00\x00\xfe\xff", "utf-32"),
        (b"\xff\xfe", "utf-16"),
        (b"\xfe\xff", "utf-16"),
        (b"\xef\xbb\xbf", "utf-8-sig"),
    ):
        if data.startswith(bom):
            return data.decode(enc, errors="replace")
    sample = data[:4096]
    if sample.count(0) * 4 >= len(sample) > 0:
        return data.decode("utf-16-be" if sample[::2].count(0) > sample[1::2].count(0) else "utf-16-le", errors="replace")
    return data.decode("utf-8", errors="replace")


def redact_text(text: str) -> tuple[str, list[Finding]]:
    """Replace detected secrets/PII with typed redaction placeholders."""
    findings = scan_text(text)
    if not findings:
        return text, []
    out: list[str] = []
    cursor = 0
    for f in findings:
        out.append(text[cursor : f.start])
        out.append(f"[REDACTED:{f.kind}]")
        cursor = f.end
    out.append(text[cursor:])
    return "".join(out), findings
