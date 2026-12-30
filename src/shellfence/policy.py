"""Public entry points: evaluate a shell command or a direct file access."""

from __future__ import annotations

import os
from typing import Literal

from .classify import enrich_decision
from .evaluator import Evaluator
from .model import Action, Decision, Inspection, Loss, Policy, PolicyError, RiskClass, Verdict, allow, deny
from .parser import SAFE, UNKNOWN, has_glob
from .paths import access_decision
from .secrets import blocking_findings

__all__ = [
    "Action",
    "Decision",
    "Inspection",
    "Loss",
    "Policy",
    "PolicyError",
    "RiskClass",
    "Verdict",
    "evaluate",
    "evaluate_command",
    "evaluate_content",
    "evaluate_file_access",
]


def evaluate_command(command: str, workspace: str, policy: Policy | None = None, cwd: str | None = None) -> Decision:
    """Evaluate a shell command string against workspace, secret, and safety policies.

    ``workspace`` is the boundary; ``cwd`` is where relative paths start (default: the workspace).
    """
    return evaluate(command, workspace, policy, cwd).decision


def evaluate(
    command: str,
    workspace: str,
    policy: Policy | None = None,
    cwd: str | None = None,
    written: frozenset[str] = frozenset(),
) -> Verdict:
    """Like evaluate_command, with every open question, deletion, write, and unverified script."""
    ws = os.path.realpath(workspace)
    start = os.path.realpath(os.path.join(ws, cwd)) if cwd else ws
    ev = Evaluator(ws, policy or Policy(), written=written)
    decision = ev.run(command, start)
    inspection = ev.inspection()
    decision = enrich_decision(decision, inspection)
    written_now = tuple(dict.fromkeys(p for p in (*ev.written_files, *ev.texts) if p))
    return Verdict(
        decision,
        tuple(enrich_decision(a, inspection) for a in dict.fromkeys(ev.asks)),
        tuple(dict.fromkeys(ev.losses)),
        written_now,
        tuple(dict.fromkeys(ev.unverified)),
        inspection,
    )


def evaluate_content(text: str, policy: Policy | None = None) -> Decision:
    """Block live credentials in content that a tool is about to write."""
    if (policy or Policy()).deny_inline_secret_in_cmd:
        found = blocking_findings(text)
        if found:
            return enrich_decision(deny("secret.in_written_content", "critical", f"Live secret material detected in file content ({found[0].kind}).", found[0].preview))
    return allow()


def evaluate_file_access(
    path: str,
    operation: Literal["read", "write", "delete"],
    workspace: str,
    policy: Policy | None = None,
    cwd: str | None = None,
) -> Decision:
    """Evaluate a direct tool file access (Read/Write/Edit) against workspace and sensitivity rules."""
    if not path or any(c == "\0" or "\ud800" <= c <= "\udfff" for c in path) or UNKNOWN in path or SAFE in path or has_glob(path):
        return enrich_decision(deny("path.invalid", "high", "Empty path or invalid characters in path.", ascii(path)))
    ws = os.path.realpath(workspace)
    base = os.path.realpath(os.path.join(ws, cwd)) if cwd else ws
    if operation == "delete" and os.path.realpath(os.path.join(base, os.path.expanduser(path))) == ws:
        return enrich_decision(deny("path.workspace_root_delete", "critical", "Deleting the workspace root is blocked.", path))
    dec = access_decision(path, operation, base, ws, policy or Policy(), expand=True, verb=operation.capitalize())
    return enrich_decision(dec or allow())
