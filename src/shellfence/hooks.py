"""PreToolUse hook adapters for Claude Code and generic JSON agent harnesses."""

from __future__ import annotations

import json
import os
import stat
from typing import Any

from .classify import enrich_decision
from .model import Decision, Inspection, Loss, Policy, Verdict, allow, ask, deny
from .paths import find_sensitive_in_tree, git_file_status, in_scope, is_harmless_device, is_own_temp
from .policy import evaluate, evaluate_command, evaluate_content, evaluate_file_access

_SHELL_TOOLS = frozenset({"bash", "shell", "command_execution"})
_WRITE_TOOLS = frozenset({"write", "edit", "multiedit", "notebookedit", "write_file", "edit_file"})
_READ_TOOLS = frozenset({"read", "read_file", "notebookread"})
_SEARCH_TOOLS = frozenset({"grep", "glob", "ls"})
_CONTENT_KEYS = ("content", "new_string", "new_source", "text")


def _is_backupable_file(path: str) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)


def _decide(
    payload: dict[str, Any],
    workspace: str | None,
    policy: Policy,
    sink: list[Verdict] | None = None,
    written: frozenset[str] = frozenset(),
) -> Decision:
    cwd = payload.get("cwd")
    if cwd is not None and (not isinstance(cwd, str) or not os.path.isabs(cwd) or "\0" in cwd):
        return deny("hook.invalid_payload", "high", "Hook payload cwd must be an absolute path.")
    boundary = os.path.realpath(workspace or cwd or os.getcwd())
    if workspace is None and (boundary == "/" or os.path.expanduser("~").startswith(boundary)):
        # The payload cwd follows the agent's own cd, so it must not open up the whole system.
        return deny("hook.workspace_too_broad", "high", "Workspace would cover the home directory or the whole system; pass --workspace.", boundary)
    start = cwd or boundary

    tool = payload.get("tool_name")
    if not isinstance(tool, str) or not tool.strip():
        return deny("hook.invalid_payload", "high", "Hook payload has no tool name.")
    name = tool.strip().lower()
    data = payload.get("tool_input")
    known = _SHELL_TOOLS | _WRITE_TOOLS | _READ_TOOLS | _SEARCH_TOOLS
    if not isinstance(data, dict):
        if name in known:
            return deny("hook.invalid_payload", "high", f"{tool}: tool_input must be an object.")
        return allow("allow.unmonitored_tool", f"Tool {tool} is outside shell/file policy scope.")

    if name in _SHELL_TOOLS or (name not in known and isinstance(data.get("command"), str)):
        cmd = data.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return deny("hook.invalid_payload", "high", f"{tool}: command must be a non-empty string.")
        verdict = evaluate(cmd, workspace=boundary, policy=policy, cwd=start, written=written)
        if sink is not None:
            sink.append(verdict)
        return verdict.decision

    if name in _WRITE_TOOLS or name in _READ_TOOLS:
        paths = [data[k] for k in ("file_path", "path", "notebook_path") if k in data]
        if not paths or not all(isinstance(p, str) and p for p in paths):
            return deny("hook.invalid_payload", "high", f"{tool}: a file path is required.")
        op = "write" if name in _WRITE_TOOLS else "read"
        found = [evaluate_file_access(p, operation=op, workspace=boundary, policy=policy, cwd=start) for p in paths]
        if op == "write":
            edits = data.get("edits") if isinstance(data.get("edits"), list) else []
            for source in [data, *(e for e in edits if isinstance(e, dict))]:
                found += [evaluate_content(source[k], policy) for k in _CONTENT_KEYS if isinstance(source.get(k), str)]
        dec = found[0]
        for action in ("deny", "ask"):
            for item in found:
                if item.action == action:
                    dec = item
                    break
            else:
                continue
            break
        if op == "write":
            resolved = tuple(dict.fromkeys(os.path.realpath(os.path.join(start, os.path.expanduser(p))) for p in paths))
            losses: tuple[Loss, ...] = ()
            inspected_paths: list[str] = []
            git_checks: list[str] = []
            backup_state = "none"
            if policy.backup and dec.action != "deny":
                found_losses: list[Loss] = []
                for r in resolved:
                    if is_harmless_device(r) or not in_scope(r, boundary, policy) or is_own_temp(r, boundary, policy) or not _is_backupable_file(r):
                        continue
                    inspected_paths.append(r)
                    gstatus = git_file_status(r)
                    if gstatus != "no_git":
                        git_checks.append(f"{r}:{gstatus}")
                    if gstatus == "clean":
                        if backup_state == "none":
                            backup_state = "not_needed"
                        continue
                    found_losses.append(Loss(r, ask("fs.no_backup", "high", f"{tool}: existing file could not be backed up before overwriting.", r), overwrite=True))
                losses = tuple(found_losses)
                if losses:
                    backup_state = "planned"
            inspection = Inspection(
                paths=tuple(dict.fromkeys(inspected_paths)),
                git=tuple(dict.fromkeys(git_checks)),
                backup=backup_state,
            )
            dec = enrich_decision(dec, inspection)
            if sink is not None:
                sink.append(Verdict(dec, losses=losses, writes=resolved, inspection=inspection))
        else:
            dec = enrich_decision(dec)
        return dec

    if name in _SEARCH_TOOLS:
        path = data.get("path") or start
        if not isinstance(path, str):
            return enrich_decision(deny("hook.invalid_payload", "high", f"{tool}: path must be a string."))
        dec = evaluate_file_access(path, operation="read", workspace=boundary, policy=policy, cwd=start)
        if dec.action == "deny":
            return dec
        root = os.path.realpath(os.path.join(start, path))
        search_inspection = Inspection()
        if name != "glob" and dec.action == "allow" and not policy.strict and not in_scope(root, os.path.realpath(boundary), policy) and os.path.isdir(root):
            secret = find_sensitive_in_tree(root, os.path.realpath(boundary), policy)
            if secret:
                search_inspection = Inspection(paths=(root, secret))
                dec = ask("path.sensitive_in_tree", "high", f"{tool} would search a sensitive file or a very large tree outside the workspace.", secret)
        for key in ("glob", "pattern") if name == "glob" else ("glob",):
            pattern = data.get(key)
            if isinstance(pattern, str) and pattern and not any(ord(c) < 32 for c in pattern):
                hit = evaluate_command(f"ls {_glob_words(pattern)}", workspace=boundary, policy=policy, cwd=path if os.path.isabs(path) else os.path.join(start, path))
                if hit.action == "deny":
                    return hit
                if hit.action == "ask" and pattern.startswith(("/", "~", "..")):
                    dec = hit if dec.action == "allow" else dec
        return enrich_decision(dec, search_inspection)

    return allow("allow.unmonitored_tool", f"Tool {tool} is outside shell/file policy scope.")


def _glob_words(pattern: str) -> str:
    """Quote everything except glob and brace syntax so the pattern is expanded like the tool does."""
    return "".join(c if c.isalnum() or c in "*?[]{},./_-~" else "\\" + c for c in pattern.lstrip("!"))


def _response(decision: Decision) -> dict[str, Any]:
    if decision.action == "allow":
        return {}
    reason = f"[shellfence:{decision.rule_id}] {decision.reason}"
    if decision.suggestion and decision.suggestion not in decision.reason:
        reason = f"{reason} Safer alternative: {decision.suggestion}"
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision.action,
            "permissionDecisionReason": reason,
        }
    }


def evaluate_claude_hook_event(
    payload: dict[str, Any],
    workspace: str | None = None,
    policy: Policy | None = None,
) -> tuple[Decision, dict[str, Any]]:
    """Evaluate a Claude Code PreToolUse JSON event and build the hook response."""
    decision = _decide(payload, workspace, policy or Policy())
    return decision, _response(decision)


def deny_response(rule_id: str, reason: str) -> str:
    return json.dumps(_response(deny(rule_id, "high", reason)))


def handle_claude_hook_json(raw_stdin: str, workspace: str | None = None, policy: Policy | None = None) -> tuple[int, str]:
    """Parse stdin JSON for Claude Code PreToolUse. Every error is a deny: a crash would not block."""
    try:
        payload = json.loads(raw_stdin)
        if not isinstance(payload, dict):
            return 0, deny_response("hook.invalid_payload", "Hook payload must be a JSON object.")
        _, response = evaluate_claude_hook_event(payload, workspace=workspace, policy=policy)
        return 0, json.dumps(response) if response else ""
    except json.JSONDecodeError as exc:
        return 0, deny_response("hook.invalid_json", f"Malformed hook payload: {exc.msg}")
    except Exception as exc:  # noqa: BLE001 - fail closed on anything unexpected
        return 0, deny_response("hook.internal_error", f"Check failed ({type(exc).__name__}); fail-closed.")
