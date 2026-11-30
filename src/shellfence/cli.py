"""Command-line entry point for shellfence."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .hooks import handle_claude_hook_json
from .policy import Policy, evaluate_command
from .secrets import redact_text, scan_text


def _load_policy(args: argparse.Namespace) -> Policy:
    if getattr(args, "policy", None):
        return Policy.from_json_file(args.policy)
    return Policy(
        allow_network=bool(getattr(args, "allow_network", False)),
        allow_workspace_rm_rf=bool(getattr(args, "allow_workspace_rm_rf", False)),
    )


def _cmd_check(args: argparse.Namespace) -> int:
    pol = _load_policy(args)
    ws = os.path.realpath(args.workspace)
    decision = evaluate_command(args.cmd, workspace=ws, policy=pol)
    if args.json:
        print(json.dumps(decision.to_dict(), ensure_ascii=False))
    else:
        print(f"{decision.action.upper()} [{decision.rule_id}] ({decision.severity}): {decision.reason}")
        if decision.evidence:
            print(f"  evidence: {decision.evidence}")
    if decision.action == "allow":
        return 0
    if decision.action == "ask":
        return 3
    return 2


def _cmd_hook(args: argparse.Namespace) -> int:
    pol = _load_policy(args)
    raw = sys.stdin.read()
    code, out = handle_claude_hook_json(raw, workspace=args.workspace, policy=pol)
    if out:
        print(out)
    return code


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.path == "-":
        text = sys.stdin.read()
    else:
        text = Path(args.path).read_text(encoding="utf-8", errors="replace")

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
    p_check.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_check.set_defaults(func=_cmd_check)

    p_hook = sub.add_parser("hook", help="Run as a PreToolUse hook reading JSON from stdin.")
    p_hook.add_argument("client", choices=["claude"], help="Agent client protocol.")
    p_hook.add_argument("--workspace", help="Override workspace root (defaults to hook payload cwd).")
    p_hook.add_argument("--policy", help="Optional path to JSON policy file.")
    p_hook.add_argument("--allow-network", action="store_true", help="Allow benign outbound HTTP GET requests.")
    p_hook.set_defaults(func=_cmd_hook)

    p_scan = sub.add_parser("scan", help="Scan text or a file for secrets and checksum-verified PII.")
    p_scan.add_argument("path", help="File path or '-' for stdin.")
    p_scan.add_argument("--redact", action="store_true", help="Print redacted text to stdout.")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_scan.set_defaults(func=_cmd_scan)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
