"""Local record of risky/harmful decisions and conservative PostToolUse learning.

Records live only in the user's state folder (protected from checked commands).
No raw command text, file contents, secrets, or command output are stored.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Any

from . import state
from .model import Decision, Inspection
from .secrets import redact_text

MAX_RECORDS = 500
MAX_LEARNED = 500

# High-control or dynamic rules that must never be permanently relaxed across sessions.
_NEVER_LEARN_RULES = frozenset(
    {
        "fs.no_backup",
        "obfuscation.dynamic_script",
        "path.sensitive_in_tree",
        "path.sensitive_write",
        "shellfence.request",
        "shellfence.settings",
    }
)


def history_file() -> Path:
    return state.state_dir() / "decisions.json"


def _short_hash(value: str, length: int = 16) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:length]


def _scrub(text: str, limit: int = 200) -> str:
    single = " ".join(text.replace("\0", " ").split())
    redacted, _ = redact_text(single)
    return redacted[:limit]


def _safe_reason(decision: Decision) -> str:
    if decision.rule_id.startswith("secret."):
        return "Inline secret or credential detected (redacted)."
    return _scrub(decision.reason, 200)


def _script_digest(scripts: tuple[str, ...]) -> str:
    digest = hashlib.sha256()
    for item in sorted(scripts):
        if item.startswith("<") or not os.path.isfile(item):
            digest.update(item.encode("utf-8", "surrogatepass"))
            digest.update(b"\0")
            continue
        try:
            info = os.stat(item)
            if info.st_size <= 1_000_000:
                digest.update(Path(item).read_bytes())
            else:
                digest.update(f"{item}:{info.st_size}:{info.st_mtime_ns}".encode("utf-8", "surrogatepass"))
        except OSError:
            digest.update(item.encode("utf-8", "surrogatepass"))
        digest.update(b"\0")
    return digest.hexdigest()[:16]


def learn_pattern(base_fingerprint: str, inspection: Inspection | None = None) -> str:
    """Stable opaque pattern hash incorporating inspected script content when present."""
    scripts = inspection.scripts if inspection else ()
    if not scripts:
        return base_fingerprint[:24]
    combined = f"{base_fingerprint}:{_script_digest(scripts)}"
    return _short_hash(combined, 24)


def _learned_key(workspace: str, rule_id: str, tool: str, pattern: str) -> str:
    return f"{_short_hash(workspace, 16)}:{rule_id}:{tool}:{pattern}"


def can_learn(decision: Decision) -> bool:
    """Only non-harmful, risky 'ask' decisions outside high-control rules may be learned."""
    return (
        decision.action == "ask"
        and decision.risk_class == "risky"
        and decision.rule_id not in _NEVER_LEARN_RULES
    )


def _valid_learned(entry: Any, workspace_hash: str, rule_id: str, tool: str, pattern: str) -> bool:
    return (
        isinstance(entry, dict)
        and entry.get("approved") is True
        and entry.get("risk_class") == "risky"
        and entry.get("action") == "ask"
        and entry.get("workspace_hash") == workspace_hash
        and entry.get("rule_id") == rule_id
        and entry.get("tool") == tool
        and entry.get("pattern") == pattern
        and rule_id not in _NEVER_LEARN_RULES
    )


def is_learned_allowed(
    workspace: str,
    tool: str,
    decision: Decision,
    pattern: str,
    *,
    count_hit: bool = True,
) -> bool:
    """True only when the user previously approved this exact risky ask via PostToolUse."""
    if not can_learn(decision):
        return False
    ws_hash = _short_hash(workspace, 16)
    key = _learned_key(workspace, decision.rule_id, tool, pattern)
    data = state.read(history_file())
    learned = data.get("learned")
    if not isinstance(learned, dict):
        return False
    entry = learned.get(key)
    if not _valid_learned(entry, ws_hash, decision.rule_id, tool, pattern):
        return False
    if count_hit:
        with state.edit(history_file()) as locked:
            store = locked.setdefault("learned", {})
            if isinstance(store, dict) and isinstance(store.get(key), dict):
                store[key]["hits"] = int(store[key].get("hits", 0)) + 1
                store[key]["last_ts"] = int(time.time())
    return True


def record(
    workspace: str,
    session: str,
    tool: str,
    decision: Decision,
    pattern: str,
    inspection: Inspection | None = None,
) -> str | None:
    """Record a risky or harmful decision locally. Returns the record id, or None if skipped."""
    if decision.risk_class not in ("risky", "harmful"):
        return None
    now = int(time.time())
    record_id = _short_hash(f"{now}:{time.monotonic_ns()}:{decision.rule_id}:{pattern}", 16)
    scripts = inspection.scripts[:5] if inspection else ()
    entry: dict[str, Any] = {
        "id": record_id,
        "ts": now,
        "workspace": _scrub(workspace, 300),
        "workspace_hash": _short_hash(workspace, 16),
        "session": _short_hash(session, 12),
        "tool": _scrub(tool, 64),
        "rule_id": decision.rule_id,
        "risk_class": decision.risk_class,
        "action": decision.action,
        "severity": decision.severity,
        "pattern": pattern[:24],
        "reason": _safe_reason(decision),
        "backup": inspection.backup if inspection and inspection.backup != "none" else "",
        "scripts": [_scrub(s if s.startswith("<") else os.path.basename(s), 80) for s in scripts],
        "approved": False,
        "learned": False,
    }
    with state.edit(history_file()) as data:
        items = data.get("records")
        if not isinstance(items, list):
            items = []
        items.append(entry)
        data["records"] = items[-MAX_RECORDS:]
    return record_id


def approve(meta: dict[str, Any]) -> bool:
    """Mark a waiting risky ask as user-approved (PostToolUse only) and learn it locally."""
    if not isinstance(meta, dict):
        return False
    rule_id = str(meta.get("rule_id") or "")
    risk_class = str(meta.get("risk_class") or "")
    action = str(meta.get("action") or "")
    workspace = str(meta.get("workspace") or "")
    tool = str(meta.get("tool") or "")
    pattern = str(meta.get("pattern") or "")
    record_id = str(meta.get("record_id") or "")
    if not (workspace and tool and pattern and rule_id):
        return False
    # Invariant: harmful decisions and non-ask decisions can never be learned.
    if risk_class != "risky" or action != "ask" or rule_id in _NEVER_LEARN_RULES:
        return False
    now = int(time.time())
    ws_hash = _short_hash(workspace, 16)
    key = _learned_key(workspace, rule_id, tool, pattern)
    with state.edit(history_file()) as data:
        records = data.get("records")
        if isinstance(records, list) and record_id:
            for item in reversed(records):
                if isinstance(item, dict) and item.get("id") == record_id:
                    item["approved"] = True
                    item["learned"] = True
                    break
        learned = data.get("learned")
        if not isinstance(learned, dict):
            learned = {}
            data["learned"] = learned
        existing = learned.get(key) if isinstance(learned.get(key), dict) else {}
        learned[key] = {
            "workspace": _scrub(workspace, 300),
            "workspace_hash": ws_hash,
            "tool": _scrub(tool, 64),
            "rule_id": rule_id,
            "risk_class": "risky",
            "action": "ask",
            "pattern": pattern[:24],
            "approved": True,
            "approved_ts": now,
            "last_ts": now,
            "hits": int(existing.get("hits", 0)),
        }
        if len(learned) > MAX_LEARNED:
            ordered = sorted(learned.items(), key=lambda kv: int(kv[1].get("last_ts", 0)) if isinstance(kv[1], dict) else 0)
            data["learned"] = dict(ordered[-MAX_LEARNED:])
    return True


def read_records(workspace: str | None = None, limit: int | None = None) -> list[dict[str, Any]]:
    """Return recorded risky/harmful decisions, newest first."""
    data = state.read(history_file())
    raw = data.get("records")
    if not isinstance(raw, list):
        return []
    ws_hash = _short_hash(workspace, 16) if workspace else None
    out = [
        item
        for item in raw
        if isinstance(item, dict) and (ws_hash is None or item.get("workspace_hash") == ws_hash)
    ]
    out.reverse()
    return out[:limit] if limit is not None and limit >= 0 else out


def read_learned(workspace: str | None = None) -> list[dict[str, Any]]:
    """Return learned user-approved risky rules, most recently used first."""
    data = state.read(history_file())
    raw = data.get("learned")
    if not isinstance(raw, dict):
        return []
    ws_hash = _short_hash(workspace, 16) if workspace else None
    out = [
        item
        for item in raw.values()
        if isinstance(item, dict) and (ws_hash is None or item.get("workspace_hash") == ws_hash)
    ]
    out.sort(key=lambda item: int(item.get("last_ts", 0)), reverse=True)
    return out


def clear(workspace: str | None = None) -> tuple[int, int]:
    """Delete recorded decisions and learned rules (all, or only for one workspace)."""
    path = history_file()
    if not path.exists():
        return 0, 0
    ws_hash = _short_hash(workspace, 16) if workspace else None
    with state.edit(path) as data:
        records = data.get("records") if isinstance(data.get("records"), list) else []
        learned = data.get("learned") if isinstance(data.get("learned"), dict) else {}
        if ws_hash is None:
            removed_records, removed_learned = len(records), len(learned)
            data["records"] = []
            data["learned"] = {}
        else:
            kept_records = [r for r in records if not (isinstance(r, dict) and r.get("workspace_hash") == ws_hash)]
            kept_learned = {k: v for k, v in learned.items() if not (isinstance(v, dict) and v.get("workspace_hash") == ws_hash)}
            removed_records = len(records) - len(kept_records)
            removed_learned = len(learned) - len(kept_learned)
            data["records"] = kept_records
            data["learned"] = kept_learned
    if ws_hash is None:
        path.unlink(missing_ok=True)
    return removed_records, removed_learned
