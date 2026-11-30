"""Deterministic secret and PII detection with checksum validation and redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    kind: str
    severity: str
    start: int
    end: int
    preview: str


_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("PEM_PRIVATE_KEY", "critical", re.compile(r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", "critical", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,64}\b")),
    ("GITHUB_FINE_PAT", "critical", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,90}\b")),
    ("ANTHROPIC_KEY", "critical", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,120}\b")),
    ("STRIPE_LIVE_KEY", "critical", re.compile(r"\bsk_live_[A-Za-z0-9]{20,64}\b")),
    ("OPENAI_KEY", "high", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,120}\b")),
    ("SLACK_TOKEN", "high", re.compile(r"\bxox[bpoa]-[A-Za-z0-9-]{16,80}\b")),
    ("GOOGLE_API_KEY", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "JWT_TOKEN",
        "medium",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,120}\.eyJ[A-Za-z0-9_-]{10,160}\.[A-Za-z0-9_-]{10,120}\b"),
    ),
]

_IBAN_CANDIDATE_RE = re.compile(r"\b([A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?)\b")
_TR_ID_CANDIDATE_RE = re.compile(r"(?<!\d)([1-9][0-9]{10})(?!\d)")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)([3-6][0-9]{3}(?:[ -]?[0-9]{4}){2}[ -]?[0-9]{3,4})(?!\d)")


def is_valid_iban(raw: str) -> bool:
    """Validate IBAN structure and ISO 13616 MOD-97 checksum."""
    cleaned = raw.replace(" ", "").upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not (cleaned[:2].isalpha() and cleaned[2:4].isdigit() and cleaned[4:].isalnum()):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + int(ch)) % 97
        else:
            val = ord(ch) - ord("A") + 10
            remainder = (remainder * 100 + val) % 97
    return remainder == 1


def is_valid_tr_national_id(digits: str) -> bool:
    """Validate 11-digit Turkish National ID (TCKN) checksum."""
    if len(digits) != 11 or not digits.isdigit() or digits[0] == "0":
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
    if not (15 <= len(digits) <= 16) or not digits.isdigit():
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


def _mask_preview(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "***" + value[-2:]
    return value[:4] + "..." + value[-4:]


def scan_text(text: str) -> list[Finding]:
    """Scan text for API keys, private keys, and checksum-verified PII."""
    findings: list[Finding] = []
    occupied: list[tuple[int, int]] = []

    def overlaps(s: int, e: int) -> bool:
        return any(not (e <= os_ or s >= oe_) for os_, oe_ in occupied)

    for kind, severity, pat in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            s, e = m.span()
            if overlaps(s, e):
                continue
            occupied.append((s, e))
            findings.append(Finding(kind=kind, severity=severity, start=s, end=e, preview=_mask_preview(m.group(0))))

    for m in _IBAN_CANDIDATE_RE.finditer(text):
        s, e = m.span(1)
        if overlaps(s, e):
            continue
        if is_valid_iban(m.group(1)):
            occupied.append((s, e))
            findings.append(Finding(kind="IBAN", severity="high", start=s, end=e, preview=_mask_preview(m.group(1))))

    for m in _CARD_CANDIDATE_RE.finditer(text):
        s, e = m.span(1)
        if overlaps(s, e):
            continue
        if is_valid_luhn(m.group(1)):
            occupied.append((s, e))
            findings.append(
                Finding(kind="PAYMENT_CARD", severity="high", start=s, end=e, preview=_mask_preview(m.group(1)))
            )

    for m in _TR_ID_CANDIDATE_RE.finditer(text):
        s, e = m.span(1)
        if overlaps(s, e):
            continue
        if is_valid_tr_national_id(m.group(1)):
            occupied.append((s, e))
            findings.append(
                Finding(kind="TR_NATIONAL_ID", severity="high", start=s, end=e, preview=_mask_preview(m.group(1)))
            )

    findings.sort(key=lambda f: f.start)
    return findings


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
