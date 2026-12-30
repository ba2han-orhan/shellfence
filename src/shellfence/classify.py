"""Four-class risk classification and safer-alternative advice for decisions."""

from __future__ import annotations

from dataclasses import replace

from .model import Decision, Inspection, RiskClass

# What the agent can do instead. The first matching prefix wins.
ADVICE = (
    ("path.sensitive", "Do not look for another way to read it. Ask the user for the one value you need, or use an example file such as .env.example."),
    ("path.private", "Ask the user for the information instead of opening the file."),
    ("secret.", "Do not repeat the secret. Read it from an environment variable that the user sets."),
    ("path.outside_workspace_delete", "Leave the file and tell the user which one can be deleted."),
    ("path.", "Work on a copy inside the project, or write the full path instead of a variable."),
    ("git.force_push", "Push to a new branch, or ask the user to run the push."),
    ("git.", "Save the work first with a commit or git stash."),
    ("fs.", "Delete smaller, exactly named folders so that they can be backed up."),
    ("interpreter.", "Put the code in a file inside the project and run that file, or use a command that only reads."),
    ("obfuscation.", "Write the command without variables or generated parts, in separate steps."),
    ("parser.", "Split it into smaller, simpler commands."),
    ("exec.pipe", "Download to a file in the project, read it, and then run it."),
    ("exec.temporary", "Put the script in the project folder and run it there."),
    ("net.outbound_request", "Continue without the download, or ask the user for the file."),
    ("net.", "Do not send local data away. Ask the user to do it."),
    ("sys.", "Give the user the exact command to run."),
)

# Ask rules that require risk inspection (script contents, paths, git, backup, or privilege/execution surface).
_RISKY_ASK_RULES = frozenset(
    {
        "container.host_access",
        "exec.awk_program",
        "exec.chroot",
        "exec.command_redefined",
        "exec.database_shell",
        "exec.helper_program",
        "exec.inline_makefile",
        "exec.pager_override",
        "exec.rsync_options",
        "exec.sed_execute",
        "exec.shell_startup_file",
        "exec.switch_user",
        "exec.temporary_program",
        "exec.wrapped_text",
        "fs.archive_absolute",
        "fs.find_delete",
        "fs.no_backup",
        "git.credentials",
        "git.dynamic_subcommand",
        "git.helper_program",
        "git.risky_subcommand",
        "interpreter.unverified_code",
        "net.config_file",
        "obfuscation.dynamic_script",
        "path.outside_workspace_delete",
        "path.outside_workspace_write",
        "path.private_outside",
        "path.sensitive_in_tree",
        "path.sensitive_write",
        "path.unknown_chdir",
        "shellfence.settings",
        "sys.service_change",
    }
)


def advice(rule: str) -> str:
    """Return a safer alternative suggestion for a blocked or asked rule."""
    return next((text for prefix, text in ADVICE if rule.startswith(prefix)), "Find a smaller step that does not need this, or skip it and tell the user.")


def has_inspection(inspection: Inspection | None) -> bool:
    """True when script contents, git state, or backup state were inspected before deciding."""
    if inspection is None:
        return False
    return bool(inspection.scripts or inspection.git or inspection.backup != "none")


def classify_decision(decision: Decision, inspection: Inspection | None = None) -> RiskClass:
    """Classify a decision into one of four classes: safe, suspicious, risky, harmful.

    - harmful: definitely harmful / fail-closed (every deny); never runs and never loosens.
    - risky: inspected first (script contents, paths, git status, backup status), or a high-risk ask.
    - suspicious: avoidable / uncertain ask with a safer alternative suggested.
    - safe: ordinary allow with no risk inspection needed.
    """
    if decision.action == "deny":
        return "harmful"
    if decision.action == "ask":
        if decision.rule_id in _RISKY_ASK_RULES or has_inspection(inspection):
            return "risky"
        return "suspicious"
    if has_inspection(inspection):
        return "risky"
    return "safe"


def enrich_decision(decision: Decision, inspection: Inspection | None = None) -> Decision:
    """Attach the computed risk class and safer suggestion without altering the action."""
    risk_class = classify_decision(decision, inspection)
    suggestion = decision.suggestion or (advice(decision.rule_id) if decision.action != "allow" else "")
    if decision.risk_class == risk_class and decision.suggestion == suggestion:
        return decision
    return replace(decision, risk_class=risk_class, suggestion=suggestion)
