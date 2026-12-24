"""Policy and decision types shared by the rule modules."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

Action = Literal["allow", "ask", "deny"]
RANK = {"allow": 0, "ask": 1, "deny": 2}


class PolicyError(ValueError):
    """The policy file is missing, malformed, or has values of the wrong type."""


@dataclass(frozen=True)
class Policy:
    allow_network: bool = False
    allow_workspace_rm_rf: bool = False
    deny_inline_secret_in_cmd: bool = True
    extra_denied_paths: tuple[str, ...] = ()
    protected_paths: tuple[str, ...] = ()  # never writable, e.g. the active policy file

    def __post_init__(self) -> None:
        for name in ("allow_network", "allow_workspace_rm_rf", "deny_inline_secret_in_cmd"):
            if not isinstance(getattr(self, name), bool):
                raise PolicyError(f"{name} must be true or false")
        for name in ("extra_denied_paths", "protected_paths"):
            value = getattr(self, name)
            if not isinstance(value, (list, tuple)) or not all(isinstance(p, str) and p.strip() for p in value):
                raise PolicyError(f"{name} must be a list of non-empty strings")
            object.__setattr__(self, name, tuple(value))

    @classmethod
    def from_json_file(cls, path: str | Path) -> "Policy":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as exc:
            raise PolicyError(f"cannot read policy file {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyError("policy file must contain a JSON object")
        known = {"allow_network", "allow_workspace_rm_rf", "deny_inline_secret_in_cmd", "extra_denied_paths"}
        unknown = sorted(set(data) - known)
        if unknown:
            raise PolicyError(f"unknown policy setting: {', '.join(unknown)}")
        return cls(**data, protected_paths=(os.path.abspath(path), os.path.realpath(path)))


@dataclass(frozen=True)
class Decision:
    action: Action
    rule_id: str
    severity: str
    reason: str
    evidence: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def allow(rule_id: str = "allow.default", reason: str = "Command passed all policy checks.") -> Decision:
    return Decision("allow", rule_id, "none", reason)


def deny(rule_id: str, severity: str, reason: str, evidence: str = "") -> Decision:
    return Decision("deny", rule_id, severity, reason, evidence[:300])


def ask(rule_id: str, severity: str, reason: str, evidence: str = "") -> Decision:
    return Decision("ask", rule_id, severity, reason, evidence[:300])
