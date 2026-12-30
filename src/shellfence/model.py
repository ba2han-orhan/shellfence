"""Policy and decision types shared by the rule modules."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

Action = Literal["allow", "ask", "deny"]
RiskClass = Literal["safe", "suspicious", "risky", "harmful"]
RANK = {"allow": 0, "ask": 1, "deny": 2}


class PolicyError(ValueError):
    """The policy file is missing, malformed, or has values of the wrong type."""


@dataclass(frozen=True)
class Policy:
    allow_network: bool = False
    allow_workspace_rm_rf: bool = False
    deny_inline_secret_in_cmd: bool = True
    strict: bool = False  # ask before any read outside the workspace, and deny every write there
    backup: bool = False  # the caller saves what a command deletes (Verdict.losses), so deleting need not ask
    trusted_paths: tuple[str, ...] = ()  # folders outside the workspace that count as part of it
    allowed_commands: tuple[str, ...] = ()  # "systemctl restart tlp": first words of commands that need no approval
    allowed_hosts: tuple[str, ...] = ()  # machines a plain download may use
    extra_denied_paths: tuple[str, ...] = ()
    protected_paths: tuple[str, ...] = ()  # never writable, e.g. the active policy file

    def __post_init__(self) -> None:
        for name in ("allow_network", "allow_workspace_rm_rf", "deny_inline_secret_in_cmd", "strict", "backup"):
            if not isinstance(getattr(self, name), bool):
                raise PolicyError(f"{name} must be true or false")
        for name in ("extra_denied_paths", "protected_paths", "trusted_paths", "allowed_commands", "allowed_hosts"):
            value = getattr(self, name)
            if not isinstance(value, (list, tuple)) or not all(isinstance(p, str) and p.strip() for p in value):
                raise PolicyError(f"{name} must be a list of non-empty strings")
            object.__setattr__(self, name, tuple(value))

    @classmethod
    def from_json_file(cls, path: str | Path, defaults: dict[str, object] | None = None) -> "Policy":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as exc:
            raise PolicyError(f"cannot read policy file {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyError("policy file must contain a JSON object")
        known = {"allow_network", "allow_workspace_rm_rf", "deny_inline_secret_in_cmd", "strict", "extra_denied_paths", "backup", "trusted_paths", "allowed_commands", "allowed_hosts"}
        unknown = sorted(set(data) - known)
        if unknown:
            raise PolicyError(f"unknown policy setting: {', '.join(unknown)}")
        return cls(**{**(defaults or {}), **data}, protected_paths=(os.path.abspath(path), os.path.realpath(path)))


@dataclass(frozen=True)
class Inspection:
    """Evidence collected before deciding on a risky command."""

    scripts: tuple[str, ...] = ()  # scripts, modules, Makefiles, package.json, or inline code inspected
    paths: tuple[str, ...] = ()  # target paths checked for script/delete/overwrite safety
    git: tuple[str, ...] = ()  # entries like "<path>:clean", "<path>:modified", "<path>:ignored"
    backup: str = "none"  # "none" | "planned" | "backed_up" | "not_needed" | "unavailable" | "failed"


@dataclass(frozen=True)
class Decision:
    action: Action
    rule_id: str
    severity: str
    reason: str
    evidence: str = ""
    scope: tuple[str, str] = ("", "")  # what an approval covers: ("path" | "command" | "host", value)
    risk_class: RiskClass = "safe"
    suggestion: str = ""

    def to_dict(self) -> dict[str, str]:
        out = asdict(self)
        del out["scope"]
        return out


@dataclass(frozen=True)
class Loss:
    """Something a command would delete or overwrite. ``fallback`` is the answer when it cannot be backed up."""

    path: str
    fallback: Decision
    names: tuple[str, ...] = ()  # only files that match one of these patterns
    repo: bool = False  # the files of a git work tree, without its .git folder
    overwrite: bool = False  # replacing an existing file; backup failure logs a note instead of asking


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    asks: tuple[Decision, ...] = ()  # everything that needs approval, not only the first
    losses: tuple[Loss, ...] = ()
    writes: tuple[str, ...] = ()  # files written by this call, tracked per session
    unverified: tuple[str, ...] = ()  # session-written scripts run without full inspection
    inspection: Inspection = Inspection()


def allow(rule_id: str = "allow.default", reason: str = "Command passed all policy checks.") -> Decision:
    return Decision("allow", rule_id, "none", reason, risk_class="safe")


def deny(rule_id: str, severity: str, reason: str, evidence: str = "") -> Decision:
    return Decision("deny", rule_id, severity, reason, evidence[:300], risk_class="harmful")


def ask(rule_id: str, severity: str, reason: str, evidence: str = "", scope: tuple[str, str] = ("", "")) -> Decision:
    return Decision("ask", rule_id, severity, reason, evidence[:300], scope, risk_class="suspicious")
