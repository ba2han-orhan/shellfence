"""PreToolUse hook adapters for Claude Code and generic JSON agent harnesses."""

from __future__ import annotations

import json
import os
from typing import Any

from .policy import Decision, Policy, evaluate_command, evaluate_file_access


def evaluate_claude_hook_event(
    payload: dict[str, Any],
    workspace: str | None = None,
    policy: Policy | None = None,
) -> tuple[Decision, dict[str, Any]]:
    """Evaluate a Claude Code PreToolUse JSON event and build the hook response."""
    ws = os.path.realpath(workspace or payload.get("cwd") or os.getcwd())
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}

    if tool_name in ("Bash", "bash", "shell", "command_execution"):
        cmd = str(tool_input.get("command") or "")
        decision = evaluate_command(cmd, workspace=ws, policy=policy)
    elif tool_name in ("Write", "Edit", "MultiEdit", "write_file", "edit_file"):
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        decision = evaluate_file_access(path, operation="write", workspace=ws, policy=policy) if path else Decision(
            action="allow", rule_id="allow.empty", severity="none", reason="No file path provided."
        )
    elif tool_name in ("Read", "read_file"):
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        decision = evaluate_file_access(path, operation="read", workspace=ws, policy=policy) if path else Decision(
            action="allow", rule_id="allow.empty", severity="none", reason="No file path provided."
        )
    else:
        decision = Decision(
            action="allow",
            rule_id="allow.unmonitored_tool",
            severity="none",
            reason=f"Tool {tool_name or 'unknown'} is outside shell/file policy scope.",
        )

    if decision.action == "allow":
        response: dict[str, Any] = {}
    else:
        response = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision.action,
                "permissionDecisionReason": f"[shellfence:{decision.rule_id}] {decision.reason}",
            }
        }
    return decision, response


def handle_claude_hook_json(raw_stdin: str, workspace: str | None = None, policy: Policy | None = None) -> tuple[int, str]:
    """Parse stdin JSON for Claude Code PreToolUse; fail-closed on malformed JSON."""
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except json.JSONDecodeError as exc:
        err_resp = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": f"[shellfence:hook.invalid_json] Malformed hook payload: {exc.msg}",
            }
        }
        return 0, json.dumps(err_resp, ensure_ascii=False)

    if not isinstance(payload, dict):
        return 0, json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "[shellfence:hook.invalid_payload] Hook payload must be a JSON object.",
                }
            }
        )

    _, response = evaluate_claude_hook_event(payload, workspace=workspace, policy=policy)
    return 0, json.dumps(response, ensure_ascii=False) if response else ""
