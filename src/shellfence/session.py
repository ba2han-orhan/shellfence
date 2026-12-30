"""The hook with a memory: approvals last, deletions are backed up, and the user gets a summary."""

from __future__ import annotations

import argparse
import json
import os
import shlex
from dataclasses import replace
from pathlib import Path
from typing import Any

from . import backup, history, state
from .classify import ADVICE as _ADVICE, advice, enrich_decision
from .hooks import _decide, _response, deny_response
from .model import Decision, Inspection, Policy, Verdict, allow, ask, deny
from .rules import OWN_PROGRAM

_OPENED = {"paths": "folder", "commands": "command", "hosts": "website"}


def _launcher() -> str:
    return shlex.quote(OWN_PROGRAM) if os.path.exists(OWN_PROGRAM) else "shellfence"


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise ValueError(message)


def parse_request(command: str) -> dict[str, Any] | None:
    """The parts of ``shellfence request ...``; None when the command is something else."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        words = list(lexer)
    except ValueError:
        return None
    if len(words) < 2 or words[1] != "request" or not (words[0] == "shellfence" or os.path.realpath(words[0]) == OWN_PROGRAM):
        return None
    if any(c in command for c in "$`\n") or any(w and set(w) <= set("();<>|&") for w in words):
        return {"error": "run the request alone, without variables or other commands"}
    parser = _Parser(add_help=False)
    for name in ("path", "command", "host"):
        parser.add_argument(f"--{name}", action="append", default=[])
    parser.add_argument("--why", default="")
    try:
        found = vars(parser.parse_args(words[2:]))
    except ValueError as exc:
        return {"error": str(exc)}
    return found


def _request(found: dict[str, Any], workspace: str) -> tuple[Decision, dict[str, list[str]]]:
    if "error" in found:
        return deny("shellfence.request", "medium", f"Invalid request: {found['error']}."), {}
    problems = [f"{p}: {why}" for p in found["path"] if (why := state.refused_path(p, workspace))]
    problems += [f"{c}: {why}" for c in found["command"] if (why := state.refused_command(c))]
    problems += [f"{h}: write only the name of the website" for h in found["host"] if not h.replace("-", "").replace(".", "").isalnum() or "." not in h]
    if problems or not (found["path"] or found["command"] or found["host"]):
        return enrich_decision(deny("shellfence.request", "medium", "This cannot be opened for a project. " + "; ".join(problems or ["Nothing was requested."]))), {}
    grants = {
        "paths": [os.path.realpath(os.path.expanduser(p)) for p in found["path"]],
        "commands": [" ".join(c.split()) for c in found["command"]],
        "hosts": [h.lower() for h in found["host"]],
    }
    lines = [f"  {_OPENED[k]}: {ascii(v)[1:-1] if not v.isprintable() else v}" for k, items in grants.items() for v in items]
    why = " ".join(found["why"].split())[:300]
    text = f"Open these for this project ({workspace}) from now on?\n" + "\n".join(lines) + (f"\nThe agent's reason: {why}" if why.isprintable() and why else "")
    return enrich_decision(ask("shellfence.request", "medium", text)), grants


def _before(payload: dict[str, Any], workspace: str, policy: Policy, session: str) -> dict[str, Any]:
    tool, data = str(payload.get("tool_name")), payload.get("tool_input")
    data = data if isinstance(data, dict) else {}
    command = data.get("command") if isinstance(data.get("command"), str) else ""
    call = payload.get("tool_use_id")
    remember: dict[str, Any] = {}

    found = parse_request(command) if "request" in command else None
    if found is not None:
        decision, grants = _request(found, workspace)
        remember = {"project": grants}
        if decision.risk_class in ("risky", "harmful"):
            req_print = state.fingerprint(tool, data, str(payload.get("cwd")))
            history.record(workspace, session, tool, decision, req_print)
    else:
        sink: list[Verdict] = []
        written = state.written_paths(session)
        decision = _decide(payload, workspace, policy, sink, written=written)
        losses = sink[0].losses if sink else ()
        written_now = sink[0].writes if sink else ()
        unverified = sink[0].unverified if sink else ()
        inspection = sink[0].inspection if sink else Inspection()
        asks = list(sink[0].asks) if sink else [decision] if decision.action == "ask" else []
        print_ = state.fingerprint(tool, data, str(payload.get("cwd")))
        pattern = history.learn_pattern(print_, inspection)
        learned_hit = False
        learn_meta: dict[str, Any] | None = None
        if decision.action == "ask" and print_ in state.read(state.session_file(session)).get("exact", []):
            decision, asks = allow("allow.approved", "Approved earlier in this conversation."), []
        elif decision.action == "ask" and history.is_learned_allowed(workspace, tool, decision, pattern):
            learned_hit = True
            decision = replace(
                allow("allow.learned", "Approved by the user earlier and learned locally."),
                risk_class="risky",
            )
            asks = []
        if decision.action == "allow" and written_now:
            state.add_written(session, written_now)
        if decision.action != "deny" and unverified:
            with state.edit(state.session_file(session)) as notes:
                note_list = notes.setdefault("notes", [])
                for path in unverified:
                    note = f"ran script without full inspection: {os.path.basename(path)} ({path})"
                    if note not in note_list:
                        note_list.append(note)
        if decision.action != "deny" and losses:
            deletes = tuple(x for x in losses if not x.overwrite)
            overwrites = tuple(x for x in losses if x.overwrite)
            label = command or f"{tool} {', '.join(os.path.basename(x.path) for x in losses[:3])}"
            try:
                name = backup.save(losses, label, workspace)
                inspection = replace(inspection, backup="backed_up")
                verb = "deleting" if deletes else "overwriting"
                with state.edit(state.session_file(session)) as notes:
                    notes.setdefault("notes", []).append(f"backed up before {verb}: {', '.join(x.path for x in losses[:3])}{' ...' if len(losses) > 3 else ''} (undo: shellfence undo {name})")
            except backup.BackupError as exc:
                if deletes and overwrites:
                    try:
                        name = backup.save(deletes, label, workspace)
                        inspection = replace(inspection, backup="backed_up")
                        with state.edit(state.session_file(session)) as notes:
                            note_list = notes.setdefault("notes", [])
                            note_list.append(f"backed up before deleting: {', '.join(x.path for x in deletes[:3])}{' ...' if len(deletes) > 3 else ''} (undo: shellfence undo {name})")
                            note_list.append(f"could not back up before overwriting: {exc}")
                    except backup.BackupError as del_exc:
                        inspection = replace(inspection, backup="failed")
                        asks += [x.fallback for x in deletes]
                        if decision.action == "allow":
                            first = deletes[0].fallback
                            decision = enrich_decision(ask(first.rule_id, first.severity, f"{first.reason} No backup was made: {del_exc}.", first.evidence), inspection)
                elif deletes:
                    inspection = replace(inspection, backup="failed")
                    asks += [x.fallback for x in deletes]
                    if decision.action == "allow":
                        first = deletes[0].fallback
                        decision = enrich_decision(ask(first.rule_id, first.severity, f"{first.reason} No backup was made: {exc}.", first.evidence), inspection)
                else:
                    inspection = replace(inspection, backup="failed")
                    with state.edit(state.session_file(session)) as notes:
                        notes.setdefault("notes", []).append(f"could not back up before overwriting: {exc}")
        session_approved = decision.rule_id == "allow.approved"
        if decision.risk_class in ("risky", "harmful") and not (learned_hit and decision.action == "allow") and not session_approved:
            record_id = history.record(workspace, session, tool, decision, pattern, inspection)
            if record_id and history.can_learn(decision):
                learn_meta = {
                    "workspace": workspace,
                    "tool": tool,
                    "rule_id": decision.rule_id,
                    "risk_class": decision.risk_class,
                    "action": decision.action,
                    "pattern": pattern,
                    "record_id": record_id,
                }
        if decision.action == "ask":
            grants = state.grants_for(asks, workspace)
            remember = {"session": {**grants, "exact": [print_]}}
            if written_now:
                remember["session"]["written"] = list(written_now)
            if learn_meta:
                remember["learn"] = learn_meta
            opened = [f"{_OPENED[k]} {v}" for k, items in grants.items() for v in items]
            suggestion = decision.suggestion or advice(decision.rule_id)
            decision = replace(
                decision,
                reason=(
                    f"{decision.reason} ({decision.evidence})\nIf you approve, this conversation will not ask again for "
                    f"{', '.join(opened) if opened else 'exactly this command'}.\nIf it is refused, the agent should: {suggestion}"
                ),
                suggestion=suggestion,
            )
    if decision.action == "ask" and os.environ.get("SHELLFENCE_UNATTENDED") == "1":
        suggestion = decision.suggestion or advice(decision.rule_id)
        with state.edit(state.session_file(session)) as notes:
            notes.setdefault("notes", []).append(f"skipped, nobody could approve it: {command[:160] or tool} [{decision.rule_id}]")
        return _response(deny(decision.rule_id, "medium", f"Nobody can approve this now. {suggestion} If that is not possible, skip this step, continue with the rest, and report it at the end."))
    if decision.action == "ask" and isinstance(call, str) and call:
        with state.edit(state.session_file(session)) as notes:
            waiting = notes.setdefault("waiting", {})
            waiting[call] = remember
            for old in list(waiting)[:-50]:
                del waiting[old]
    if decision.action == "deny" and decision.rule_id != "shellfence.request":
        suggestion = decision.suggestion or advice(decision.rule_id)
        decision = replace(decision, reason=f"{decision.reason} {suggestion}", suggestion=suggestion)
    return _response(decision)


def _after(payload: dict[str, Any], workspace: str, session: str, approved_by_user: bool = False) -> dict[str, Any]:
    """The call ran although shellfence asked about it, so the user approved it."""
    call = payload.get("tool_use_id")
    if call not in state.read(state.session_file(session)).get("waiting", {}):
        return {}
    with state.edit(state.session_file(session)) as notes:
        got = notes.get("waiting", {}).pop(call, None) or {}
        state.merge(notes, got.get("session", {}))
    if got.get("project"):
        state.save_project_grants(workspace, got["project"])
    if approved_by_user and got.get("learn"):
        history.approve(got["learn"])
    return {}


def _summary(session: str) -> dict[str, Any]:
    if not {"notes", "waiting"} & set(state.read(state.session_file(session))):
        return {}
    with state.edit(state.session_file(session)) as data:
        notes = data.pop("notes", [])
        data.pop("waiting", None)  # what was refused in this turn stays refused
    if not notes:
        return {}
    shown = notes[-8:]
    more = f"\n- and {len(notes) - 8} more (shellfence log)" if len(notes) > 8 else ""
    return {"systemMessage": "shellfence:\n" + "\n".join(f"- {n}" for n in shown) + more}


def _start(workspace: str) -> dict[str, Any]:
    state.clean_sessions()
    text = (
        "shellfence checks commands before they run. Ordinary work in the project needs no approval, and deleted files are backed up first.\n"
        "Before work that needs folders outside the project, system services, or downloads, ask for everything in ONE command, "
        "run alone, naming only what the task needs:\n"
        f"  {_launcher()} request --path /full/folder --command \"systemctl restart tlp\" --host example.com --why \"short reason\"\n"
        "The user approves it once and it stays open for this project. Credentials can never be opened. "
        f"When a command is refused, follow the advice in the message instead of trying the same thing in another form. {_launcher()} undo brings back the last deleted or overwritten files."
    )
    open_now = {k: v for k, v in state.project_grants(workspace).items() if k in _OPENED and v}
    if open_now:
        text += "\nAlready open for this project: " + json.dumps(open_now, ensure_ascii=False)
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": text}}


def handle(raw: str, workspace: str | None, own: Path | None = None, **flags: bool) -> str:
    """Answer one hook event. A check that fails is a deny; other events never disturb the user."""
    event = "PreToolUse"
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return deny_response("hook.invalid_payload", "Hook payload must be a JSON object.")
        event = payload.get("hook_event_name") or event
        base = os.path.realpath(workspace or payload.get("cwd") or os.getcwd())
        session = str(payload.get("session_id") or "none")
        if event == "PreToolUse":
            policy = state.load_policy(base, session, own)
            for name, value in flags.items():
                if value:
                    policy = replace(policy, **{name: True})
            out = _before(payload, base, policy, session) if workspace else _response(_decide(payload, None, policy))
        elif event in ("PostToolUse", "PostToolUseFailure"):
            out = _after(payload, base, session, approved_by_user=(event == "PostToolUse"))
        elif event == "Stop":
            out = _summary(session)
        elif event == "SessionStart":
            out = _start(base)
        else:
            out = {}
        return json.dumps(out) if out else ""
    except Exception as exc:  # noqa: BLE001
        if event != "PreToolUse":
            return ""
        return deny_response("hook.internal_error", f"Check failed ({type(exc).__name__}: {ascii(exc)[:200]}); fail-closed.")
