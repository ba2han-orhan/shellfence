"""Command-line entry point for shellfence."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import backup, doctor, history, session, state
from .hooks import deny_response
from .policy import Policy, PolicyError, evaluate_command
from .secrets import decode_bytes, redact_text, scan_text


def _load_policy(args: argparse.Namespace) -> Policy:
    if getattr(args, "policy", None):
        return Policy.from_json_file(args.policy)
    return Policy(
        allow_network=bool(getattr(args, "allow_network", False)),
        allow_workspace_rm_rf=bool(getattr(args, "allow_workspace_rm_rf", False)),
        strict=bool(getattr(args, "strict", False)),
    )


def _read_stdin() -> bytes:
    buffer = getattr(sys.stdin, "buffer", None)
    return buffer.read() if buffer else sys.stdin.read().encode("utf-8", "surrogatepass")


def _cmd_check(args: argparse.Namespace) -> int:
    pol = _load_policy(args)
    ws = os.path.realpath(args.workspace)
    decision = evaluate_command(args.cmd, workspace=ws, policy=pol)
    if args.json:
        print(json.dumps(decision.to_dict(), ensure_ascii=False))
    else:
        print(f"{decision.action.upper()} [{decision.rule_id}] ({decision.severity}): {decision.reason}")
        print(f"  class: {decision.risk_class}")
        if decision.evidence:
            print(f"  evidence: {decision.evidence}")
        if decision.suggestion:
            print(f"  suggestion: {decision.suggestion}")
    if decision.action == "allow":
        return 0
    if decision.action == "ask":
        return 3
    return 2


def _cmd_hook(args: argparse.Namespace) -> int:
    # Claude Code only blocks on an explicit deny or exit code 2, so no error may escape from here.
    try:
        raw = _read_stdin().decode("utf-8")
        # CLAUDE_PROJECT_DIR is set by Claude Code itself and does not move when the agent runs cd.
        workspace = args.workspace or os.environ.get("CLAUDE_PROJECT_DIR") or None
        out = session.handle(raw, workspace, Path(args.policy) if args.policy else None, allow_network=args.allow_network, strict=args.strict)
        code = 0
    except Exception as exc:  # noqa: BLE001
        code, out = 0, deny_response("hook.setup_error", f"{type(exc).__name__}: {ascii(exc)[:200]}; fail-closed.")
    if out:
        print(out)
    return code


def _cmd_undo(args: argparse.Namespace) -> int:
    found = backup.listing()
    if not found:
        print("There are no backups.")
        return 1
    name = args.name or found[0][0]
    try:
        done, kept = backup.restore(name, overwrite=args.overwrite)
    except backup.BackupError as exc:
        print(f"shellfence: {exc}", file=sys.stderr)
        return 1
    print(f"Restored {len(done)} files from {name}.")
    for path in kept[:20]:
        print(f"  left alone, a different file is there now: {path}")
    if kept:
        print("Use --overwrite to replace them.")
    return 0


def _cmd_log(args: argparse.Namespace) -> int:
    for name, data in backup.listing()[: args.count]:
        print(f"{name}  {sum('file' in i for i in data['items'])} files  {data['command'].splitlines()[0][:100] if data['command'] else ''}")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    ws = os.path.realpath(args.workspace)
    policy = state.load_policy(ws)
    print(f"Settings: {state.config_file()}{'' if state.config_file().exists() else ' (not there, defaults are used)'}")
    print(f"Mode: {'strict' if policy.strict else 'default'}, backups {'on' if policy.backup else 'off'} in {backup.folder()}")
    print(f"Open for {ws}:")
    for kind, items in (("folder", policy.trusted_paths), ("command", policy.allowed_commands), ("website", policy.allowed_hosts)):
        for item in items:
            print(f"  {kind}: {item}")
    return 0


def _cmd_forget(args: argparse.Namespace) -> int:
    ws = os.path.realpath(args.workspace)
    state.forget_project(ws)
    history.clear(workspace=ws)
    print("Approvals and learned records for this project are removed.")
    return 0


def _cmd_records(args: argparse.Namespace) -> int:
    ws = os.path.realpath(args.workspace) if args.workspace else None
    if args.clear:
        removed_records, removed_learned = history.clear(workspace=ws)
        scope = f" for {ws}" if ws else ""
        print(f"Removed {removed_records} records and {removed_learned} learned rules{scope}.")
        return 0
    if args.learned:
        learned = history.read_learned(workspace=ws)
        if args.json:
            print(json.dumps(learned, ensure_ascii=False))
            return 0
        if not learned:
            print("No learned rules.")
            return 0
        for item in learned:
            print(f"{item.get('last_ts', item.get('approved_ts', 0))}  [{item.get('rule_id')}] tool={item.get('tool')} hits={item.get('hits', 0)}  {item.get('workspace', '')}")
        return 0
    records = history.read_records(workspace=ws, limit=args.count)
    if args.json:
        print(json.dumps(records, ensure_ascii=False))
        return 0
    if not records:
        print("No recorded risky or harmful decisions.")
        return 0
    for item in records:
        mark = " approved" if item.get("approved") else ""
        print(f"{item.get('ts', 0)}  {item.get('risk_class', ''):7} {item.get('action', ''):5} [{item.get('rule_id', '')}]{mark}  {item.get('tool', '')}: {item.get('reason', '')}")
    return 0


def _cmd_request(args: argparse.Namespace) -> int:
    print("If shellfence runs as a hook, this request is now open for the project. See: shellfence status")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = doctor.run_doctor(args.workspace)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(doctor.format_doctor(report))
    return 0 if report["ok"] else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    text = decode_bytes(_read_stdin() if args.path == "-" else Path(args.path).read_bytes())

    if args.redact:
        redacted, findings = redact_text(text)
        print(redacted, end="")
        return 2 if findings else 0

    findings = scan_text(text)
    if args.json:
        print(
            json.dumps(
                [
                    {"kind": f.kind, "severity": f.severity, "start": f.start, "end": f.end, "preview": f.preview}
                    for f in findings
                ],
                ensure_ascii=False,
            )
        )
    else:
        if not findings:
            print("CLEAN: 0 secrets or verified PII findings.")
        else:
            for f in findings:
                print(f"FOUND [{f.severity}] {f.kind} at {f.start}:{f.end} ({f.preview})")
    return 2 if findings else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shellfence",
        description="Pre-execution security gate and secret/PII scanner for AI coding agents.",
    )
    sub = p.add_subparsers(dest="subcmd", required=True)

    p_check = sub.add_parser("check", help="Evaluate a single shell command against workspace policy.")
    p_check.add_argument("--cmd", required=True, help="Shell command string to inspect.")
    p_check.add_argument("--workspace", default=".", help="Workspace root directory (default: current directory).")
    p_check.add_argument("--policy", help="Optional path to JSON policy file.")
    p_check.add_argument("--allow-network", action="store_true", help="Allow benign outbound HTTP GET requests.")
    p_check.add_argument("--allow-workspace-rm-rf", action="store_true", help="Allow rm -rf on workspace subdirectories.")
    p_check.add_argument("--strict", action="store_true", help="Ask before reads outside the workspace and deny writes there.")
    p_check.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_check.set_defaults(func=_cmd_check)

    p_hook = sub.add_parser("hook", help="Run as a PreToolUse hook reading JSON from stdin.")
    p_hook.add_argument("client", choices=["claude"], help="Agent client protocol.")
    p_hook.add_argument("--workspace", help="Workspace root (default: CLAUDE_PROJECT_DIR, then the payload cwd).")
    p_hook.add_argument("--policy", help="Optional path to JSON policy file.")
    p_hook.add_argument("--allow-network", action="store_true", help="Allow benign outbound HTTP GET requests.")
    p_hook.add_argument("--strict", action="store_true", help="Ask before reads outside the workspace and deny writes there.")
    p_hook.set_defaults(func=_cmd_hook)

    p_undo = sub.add_parser("undo", help="Bring back files that were backed up before a command deleted or overwrote them.")
    p_undo.add_argument("name", nargs="?", help="Backup name from 'shellfence log' (default: the last one).")
    p_undo.add_argument("--overwrite", action="store_true", help="Replace files that changed since then.")
    p_undo.set_defaults(func=_cmd_undo)

    p_log = sub.add_parser("log", help="List backups, newest first.")
    p_log.add_argument("-n", "--count", type=int, default=20)
    p_log.set_defaults(func=_cmd_log)

    p_records = sub.add_parser("records", help="Read or clear local records of risky and harmful decisions.")
    p_records.add_argument("-n", "--count", type=int, default=50, help="Maximum number of records to show (default: 50).")
    p_records.add_argument("--workspace", help="Filter or clear only this workspace.")
    p_records.add_argument("--learned", action="store_true", help="Show learned user-approved rules instead of decision events.")
    p_records.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_records.add_argument("--clear", action="store_true", help="Delete local decision records and learned rules.")
    p_records.set_defaults(func=_cmd_records)

    for name, func, text in (("status", _cmd_status, "Show settings and what is open for this project."), ("forget", _cmd_forget, "Remove every approval and learned record of this project.")):
        p_state = sub.add_parser(name, help=text)
        p_state.add_argument("--workspace", default=".")
        p_state.set_defaults(func=func)

    p_request = sub.add_parser("request", help="Used by the agent: ask the user once for everything a task needs.")
    for name in ("path", "command", "host"):
        p_request.add_argument(f"--{name}", action="append")
    p_request.add_argument("--why")
    p_request.set_defaults(func=_cmd_request)

    p_scan = sub.add_parser("scan", help="Scan text or a file for secrets and checksum-verified PII.")
    p_scan.add_argument("path", help="File path or '-' for stdin.")
    p_scan.add_argument("--redact", action="store_true", help="Print redacted text to stdout.")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_scan.set_defaults(func=_cmd_scan)

    p_doctor = sub.add_parser("doctor", help="Check installation, hooks, environment, version, and engine health.")
    p_doctor.add_argument("--workspace", default=".", help="Workspace root directory (default: current directory).")
    p_doctor.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_doctor.set_defaults(func=_cmd_doctor)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (PolicyError, OSError) as exc:
        print(f"shellfence: {exc}", file=sys.stderr)
        return 1 if args.subcmd == "scan" else 2


if __name__ == "__main__":
    raise SystemExit(main())
