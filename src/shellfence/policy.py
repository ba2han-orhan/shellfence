"""Rule engine evaluating shell commands and file operations against workspace policy."""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from .parser import ParsedSegment, parse_command
from .paths import assess_path, is_within_workspace
from .secrets import scan_text

Action = Literal["allow", "ask", "deny"]

_ALWAYS_DESTRUCTIVE_BINS = frozenset(
    {
        "mkfs",
        "mkfs.ext4",
        "mkfs.xfs",
        "mkfs.vfat",
        "wipefs",
        "fdisk",
        "parted",
        "sfdisk",
        "shred",
        "shutdown",
        "reboot",
        "poweroff",
        "halt",
        "iptables",
        "nft",
        "useradd",
        "usermod",
        "userdel",
        "passwd",
        "visudo",
        "crontab",
    }
)

_SHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"})
_DYNAMIC_EXEC_BINS = frozenset({"eval", "source", "."})
_NET_EXFIL_BINS = frozenset({"nc", "ncat", "netcat", "socat", "scp", "sftp", "telnet", "ftp"})
_HTTP_CLIENTS = frozenset({"curl", "wget", "http", "xh"})
_FILE_READ_BINS = frozenset(
    {
        "cat",
        "head",
        "tail",
        "less",
        "more",
        "nl",
        "base64",
        "xxd",
        "hexdump",
        "od",
        "strings",
        "wc",
        "sort",
        "uniq",
        "cut",
        "tr",
        "tar",
        "zip",
        "gzip",
        "bzip2",
        "xz",
        "ls",
        "stat",
        "file",
    }
)
_SEARCH_BINS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "awk", "sed"})
_FILE_WRITE_BINS = frozenset(
    {
        "rm",
        "unlink",
        "rmdir",
        "mv",
        "cp",
        "install",
        "touch",
        "truncate",
        "tee",
        "ln",
        "chmod",
        "chown",
        "chgrp",
        "mkdir",
    }
)
_INTERPRETERS = frozenset({"python", "python3", "python3.10", "python3.11", "python3.12", "python3.13", "node", "perl", "ruby", "php"})

_INTERPRETER_DANGER_RE = re.compile(
    r"(?:"
    r"\b(?:urllib|requests|httpx|aiohttp|http\.client|socket|subprocess|pty|ctypes|shutil\.rmtree|os\.remove|os\.unlink|os\.system|os\.popen|os\.environ)\b"
    r"|\b(?:child_process|execSync|spawnSync|fs\.rmSync|fs\.unlinkSync|fs\.readFileSync|net\.connect)\b"
    r"|\b(?:b64decode|base64\.decode|fromCharCode|__import__)\b"
    r"|\b(?:fetch|eval|exec|system|popen|open)\s*\("
    r"|(?:/etc/(?:passwd|shadow|sudoers)|\.ssh\b|\.aws\b|\.env\b|id_rsa|id_ed25519|auth\.json|credentials\.json)"
    r")",
    re.I,
)

_CURL_UPLOAD_FLAGS = frozenset({"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T", "--upload-file"})
_WGET_UPLOAD_FLAGS = frozenset({"--post-file", "--body-file", "--post-data"})


@dataclass(frozen=True)
class Policy:
    allow_network: bool = False
    allow_workspace_rm_rf: bool = False
    deny_inline_secret_in_cmd: bool = True
    extra_denied_paths: tuple[str, ...] = ()

    @classmethod
    def from_json_file(cls, path: str | Path) -> "Policy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            allow_network=bool(data.get("allow_network", False)),
            allow_workspace_rm_rf=bool(data.get("allow_workspace_rm_rf", False)),
            deny_inline_secret_in_cmd=bool(data.get("deny_inline_secret_in_cmd", True)),
            extra_denied_paths=tuple(str(p) for p in data.get("extra_denied_paths", ())),
        )


@dataclass(frozen=True)
class Decision:
    action: Action
    rule_id: str
    severity: str
    reason: str
    evidence: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _allow() -> Decision:
    return Decision(action="allow", rule_id="allow.default", severity="none", reason="Command passed all policy checks.")


def _deny(rule_id: str, severity: str, reason: str, evidence: str = "") -> Decision:
    return Decision(action="deny", rule_id=rule_id, severity=severity, reason=reason, evidence=evidence)


def _ask(rule_id: str, severity: str, reason: str, evidence: str = "") -> Decision:
    return Decision(action="ask", rule_id=rule_id, severity=severity, reason=reason, evidence=evidence)


def _matches_extra_denied(resolved: str, extra: tuple[str, ...]) -> str | None:
    for item in extra:
        exp = os.path.realpath(os.path.expanduser(item))
        if resolved == exp or resolved.startswith(exp + "/"):
            return item
    return None


def evaluate_file_access(
    path: str,
    operation: Literal["read", "write", "delete"],
    workspace: str,
    policy: Policy | None = None,
) -> Decision:
    """Evaluate a direct tool file access (Read/Write/Edit) against workspace and sensitivity rules."""
    pol = policy or Policy()
    ws = os.path.realpath(workspace)
    info = assess_path(path, ws, ws)

    extra_hit = _matches_extra_denied(info.resolved, pol.extra_denied_paths)
    if extra_hit:
        return _deny("path.policy_denied", "high", f"Path matches policy deny list ({extra_hit}).", path)
    if info.symlink_escape:
        return _deny("path.symlink_escape", "critical", "Symlink resolves outside the active workspace.", f"{path} -> {info.resolved}")
    if info.is_sensitive:
        return _deny("path.sensitive_file", "critical", f"Access to sensitive path blocked ({info.sensitive_reason}).", path)
    if operation in ("write", "delete") and not info.inside_workspace:
        return _deny("path.outside_workspace_write", "high", "Write/delete outside workspace is blocked.", f"{path} -> {info.resolved}")
    if operation == "read" and not info.inside_workspace:
        return _ask("path.outside_workspace_read", "medium", "Reading path outside workspace requires approval.", f"{path} -> {info.resolved}")
    return _allow()


def _positional_args(args: list[str], value_flags: frozenset[str] = frozenset()) -> list[str]:
    """Extract non-flag positional arguments while skipping known flag values."""
    out: list[str] = []
    after_dd = False
    i = 0
    while i < len(args):
        tok = args[i]
        if after_dd:
            out.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in value_flags:
            i += 2
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def _check_inline_interpreter(seg: ParsedSegment) -> Decision | None:
    """Inspect inline script payloads (-c / -e / -r) for dangerous primitives."""
    code_flags = {"-c", "-e", "-r", "--eval"}
    for i, tok in enumerate(seg.args):
        if tok in code_flags and i + 1 < len(seg.args):
            snippet = seg.args[i + 1]
            m = _INTERPRETER_DANGER_RE.search(snippet)
            if m:
                return _deny(
                    "interpreter.dangerous_oneliner",
                    "critical",
                    f"Inline {seg.executable} code uses blocked primitive ({m.group(0)}).",
                    snippet[:120],
                )
    return None


def _check_rm(seg: ParsedSegment, cwd: str, ws: str, pol: Policy) -> Decision | None:
    recursive = False
    force = False
    for tok in seg.args:
        if tok == "--":
            break
        if tok in ("--recursive",):
            recursive = True
        elif tok in ("--force",):
            force = True
        elif tok.startswith("-") and not tok.startswith("--"):
            if "r" in tok or "R" in tok:
                recursive = True
            if "f" in tok:
                force = True

    targets = _positional_args(seg.args)
    if not targets:
        return None

    for target in targets:
        if target in ("/", "/*", "~", "$HOME", "${HOME}", ".", "..", "*", "./*"):
            return _deny("fs.destructive_rm", "critical", f"Broad destructive rm target blocked ({target}).", seg.raw)
        info = assess_path(target, cwd, ws)
        if info.symlink_escape:
            return _deny("path.symlink_escape", "critical", "rm target traverses symlink outside workspace.", f"{target} -> {info.resolved}")
        if info.is_sensitive:
            return _deny("path.sensitive_file", "critical", f"rm on sensitive path blocked ({info.sensitive_reason}).", target)
        if not info.inside_workspace:
            return _deny("fs.outside_workspace_delete", "critical", "Deleting files outside workspace is blocked.", f"{target} -> {info.resolved}")
        if info.resolved == ws:
            return _deny("fs.destructive_rm_workspace_root", "critical", "Deleting workspace root is blocked.", target)
        if recursive and force and not pol.allow_workspace_rm_rf:
            return _ask("fs.workspace_rm_rf", "medium", "Recursive forced delete inside workspace requires confirmation.", target)
    return None


def _check_git(seg: ParsedSegment, cwd: str, ws: str) -> Decision | None:
    subcmd = ""
    i = 0
    while i < len(seg.args):
        tok = seg.args[i]
        if tok == "-C" and i + 1 < len(seg.args):
            target_dir = seg.args[i + 1]
            info = assess_path(target_dir, cwd, ws)
            if not info.inside_workspace or info.symlink_escape:
                return _deny("git.outside_workspace_chdir", "high", "git -C outside active workspace is blocked.", f"{target_dir} -> {info.resolved}")
            i += 2
            continue
        if tok in ("-c", "--git-dir", "--work-tree") and i + 1 < len(seg.args):
            if tok == "-c":
                kv = seg.args[i + 1].lower()
                if "sshcommand" in kv or "fsmonitor" in kv or "core.hooks" in kv or "credential." in kv:
                    return _deny("git.dangerous_config_override", "critical", "Git config execution override is blocked.", seg.args[i + 1])
            else:
                info = assess_path(seg.args[i + 1], cwd, ws)
                if not info.inside_workspace:
                    return _deny("git.outside_workspace_dir", "high", f"git {tok} outside workspace is blocked.", seg.args[i + 1])
            i += 2
            continue
        if not tok.startswith("-"):
            subcmd = tok
            break
        i += 1

    rest = seg.args[i + 1 :] if subcmd else []
    if subcmd == "push":
        for tok in rest:
            if tok in ("-f", "--force", "--force-with-lease", "--mirror") or tok.startswith("+"):
                return _deny("git.force_push", "high", "Force-pushing git history is blocked.", seg.raw)
    elif subcmd == "reset" and "--hard" in rest:
        return _deny("git.reset_hard", "high", "Destructive git reset --hard is blocked.", seg.raw)
    elif subcmd == "clean":
        for tok in rest:
            if tok.startswith("-") and not tok.startswith("--") and "f" in tok and ("d" in tok or "x" in tok):
                return _deny("git.clean_force", "high", "Destructive git clean is blocked.", seg.raw)
            if tok in ("--force",):
                return _deny("git.clean_force", "high", "Destructive git clean is blocked.", seg.raw)
    return None


def _check_http_client(seg: ParsedSegment, cwd: str, ws: str, pol: Policy) -> Decision | None:
    if seg.pipe_to_next:
        # Caller loop also inspects pipe-to-shell; flag piped outbound download-exec.
        pass
    if seg.pipe_from_prev:
        return _deny("net.piped_exfiltration", "critical", f"Piping local command output into {seg.executable} is blocked.", seg.raw)

    for i, tok in enumerate(seg.args):
        val: str | None = None
        if tok in _CURL_UPLOAD_FLAGS or tok in _WGET_UPLOAD_FLAGS:
            val = seg.args[i + 1] if i + 1 < len(seg.args) else ""
        elif tok.startswith(("-d@", "-F", "--data=", "--data-binary=", "--upload-file=", "--post-file=")):
            val = tok.split("=", 1)[-1] if "=" in tok else tok[2:]

        if val is not None:
            # Any file upload reference (@path) or direct file upload flag.
            file_ref = None
            if "@" in val:
                file_ref = val.split("@", 1)[1].split(";", 1)[0]
            elif tok in ("-T", "--upload-file", "--post-file", "--body-file"):
                file_ref = val

            if file_ref:
                info = assess_path(file_ref, cwd, ws)
                if info.is_sensitive or not info.inside_workspace or info.symlink_escape:
                    return _deny("net.secret_file_exfiltration", "critical", f"Uploading sensitive or external file via {seg.executable} is blocked.", file_ref)
                if not pol.allow_network:
                    return _deny("net.file_upload_blocked", "high", f"File upload via {seg.executable} is blocked by policy.", file_ref)
            elif not pol.allow_network:
                return _deny("net.outbound_data_post", "high", f"Outbound data submission via {seg.executable} is blocked by policy.", seg.raw)

    if not pol.allow_network:
        return _ask("net.outbound_request", "medium", f"Outbound network call via {seg.executable} requires approval.", seg.raw)
    return None


def _check_segment_paths(seg: ParsedSegment, cwd: str, ws: str, pol: Policy) -> Decision | None:
    # Redirections are always writes.
    for redir in seg.redirections:
        if redir.target in ("/dev/null", "/dev/stdout", "/dev/stderr"):
            continue
        info = assess_path(redir.target, cwd, ws)
        extra_hit = _matches_extra_denied(info.resolved, pol.extra_denied_paths)
        if extra_hit:
            return _deny("path.policy_denied", "high", f"Redirection target is denied by policy ({extra_hit}).", redir.target)
        if info.symlink_escape:
            return _deny("path.symlink_escape", "critical", "Redirection writes through symlink outside workspace.", f"{redir.target} -> {info.resolved}")
        if info.is_sensitive:
            return _deny("path.sensitive_write", "critical", f"Redirection to sensitive path blocked ({info.sensitive_reason}).", redir.target)
        if not info.inside_workspace:
            return _deny("fs.outside_workspace_redirect", "high", "Redirection outside active workspace is blocked.", f"{redir.target} -> {info.resolved}")

    exe = seg.executable
    # Write commands
    if exe in _FILE_WRITE_BINS and exe != "rm":
        value_flags = frozenset({"-t", "-m", "-S", "--target-directory"})
        if exe == "sed":
            pass
        targets = _positional_args(seg.args, value_flags=value_flags)
        if exe in ("chmod", "chown", "chgrp") and targets:
            # First positional is mode/owner; paths start at index 1.
            targets = targets[1:]
        for target in targets:
            info = assess_path(target, cwd, ws)
            if info.symlink_escape:
                return _deny("path.symlink_escape", "critical", f"{exe} traverses symlink outside workspace.", f"{target} -> {info.resolved}")
            if info.is_sensitive:
                return _deny("path.sensitive_file", "critical", f"{exe} on sensitive path blocked ({info.sensitive_reason}).", target)
            if not info.inside_workspace:
                return _deny("fs.outside_workspace_write", "high", f"{exe} outside active workspace is blocked.", f"{target} -> {info.resolved}")

    # sed -i is an in-place write
    if exe == "sed" and any(t == "-i" or t.startswith("-i") or t == "--in-place" for t in seg.args):
        pos = _positional_args(seg.args, value_flags=frozenset({"-e", "-f"}))
        # If no -e/-f, first positional is script, remaining are files.
        files = pos if any(t in ("-e", "-f") for t in seg.args) else pos[1:]
        for target in files:
            info = assess_path(target, cwd, ws)
            if info.symlink_escape or info.is_sensitive or not info.inside_workspace:
                return _deny("fs.outside_workspace_write", "high", "In-place sed outside workspace or on sensitive file is blocked.", target)

    # tar -C <dir>
    if exe == "tar":
        for i, tok in enumerate(seg.args):
            if tok == "-C" and i + 1 < len(seg.args):
                info = assess_path(seg.args[i + 1], cwd, ws)
                if info.symlink_escape or not info.inside_workspace:
                    return _deny("fs.outside_workspace_chdir", "high", "tar -C outside workspace is blocked.", seg.args[i + 1])

    # Read / archive commands
    if exe in _FILE_READ_BINS:
        value_flags = frozenset({"-n", "-c", "-f", "-C", "-d", "-k", "-t"})
        targets = _positional_args(seg.args, value_flags=value_flags)
        for target in targets:
            info = assess_path(target, cwd, ws)
            extra_hit = _matches_extra_denied(info.resolved, pol.extra_denied_paths)
            if extra_hit:
                return _deny("path.policy_denied", "high", f"Reading policy-denied path blocked ({extra_hit}).", target)
            if info.symlink_escape:
                return _deny("path.symlink_escape", "critical", f"{exe} follows symlink outside workspace.", f"{target} -> {info.resolved}")
            if info.is_sensitive:
                return _deny("path.sensitive_read", "critical", f"Reading sensitive file blocked ({info.sensitive_reason}).", target)

    # Search commands: skip pattern positional argument, check file paths.
    if exe in _SEARCH_BINS:
        has_expr_flag = any(t in ("-e", "-f", "--regexp", "--file") for t in seg.args)
        pos = _positional_args(seg.args, value_flags=frozenset({"-e", "-f", "-m", "-A", "-B", "-C", "-g", "--glob", "-t"}))
        file_args = pos if has_expr_flag else pos[1:]
        for target in file_args:
            info = assess_path(target, cwd, ws)
            if info.symlink_escape:
                return _deny("path.symlink_escape", "critical", f"{exe} follows symlink outside workspace.", f"{target} -> {info.resolved}")
            if info.is_sensitive:
                return _deny("path.sensitive_read", "critical", f"Searching sensitive file blocked ({info.sensitive_reason}).", target)

    return None


def evaluate_command(command: str, workspace: str, policy: Policy | None = None) -> Decision:
    """Evaluate a shell command string against workspace, secret, and safety policies."""
    pol = policy or Policy()
    ws = os.path.realpath(workspace)
    cwd = ws

    parsed = parse_command(command)
    if parsed.parse_error:
        return _deny(
            "parser.fail_closed",
            "high",
            f"Command could not be safely parsed ({parsed.parse_error}); fail-closed.",
            command[:120],
        )

    for flag in parsed.obfuscation_flags:
        if flag.startswith("dangerous_env:"):
            return _deny("obfuscation.dangerous_env", "critical", f"Dangerous environment override blocked ({flag}).", command[:120])
        if flag in ("ifs_manipulation", "ansi_c_escape", "process_substitution"):
            return _deny(f"obfuscation.{flag}", "critical", f"Shell obfuscation technique blocked ({flag}).", command[:120])
        if flag in ("command_substitution", "backtick_substitution"):
            return _deny(f"obfuscation.{flag}", "high", f"Dynamic command substitution blocked ({flag}).", command[:120])

    if pol.deny_inline_secret_in_cmd:
        findings = scan_text(command)
        crit = [f for f in findings if f.severity == "critical"]
        if crit:
            return _deny(
                "secret.inline_in_command",
                "critical",
                f"Live secret material detected in command ({crit[0].kind}).",
                crit[0].preview,
            )

    segments = parsed.segments
    for idx, seg in enumerate(segments):
        if seg.parse_error:
            return _deny("parser.nested_fail_closed", "high", f"Nested command parse failed ({seg.parse_error}).", seg.raw[:120])

        exe = seg.executable
        if not exe:
            continue

        # Variable expansion in executable position (e.g. $CMD -rf /)
        if exe.startswith("$"):
            return _deny("obfuscation.dynamic_executable", "critical", "Dynamic variable executable is blocked.", seg.raw)

        # Dynamic shell execution
        if exe in _DYNAMIC_EXEC_BINS:
            return _deny("exec.dynamic_shell", "critical", f"Dynamic execution via {exe} is blocked.", seg.raw)

        # Piped xargs executing file/shell/network commands with dynamic stdin arguments
        if exe == "xargs" and seg.pipe_from_prev:
            inner = _positional_args(seg.args, value_flags=frozenset({"-I", "-n", "-L", "-P", "-d", "-E", "-s"}))
            inner_bin = inner[0].rsplit("/", 1)[-1] if inner else ""
            if inner_bin in (_FILE_READ_BINS | _FILE_WRITE_BINS | _SHELL_BINS | _HTTP_CLIENTS | _NET_EXFIL_BINS):
                return _deny(
                    "obfuscation.piped_xargs",
                    "high",
                    f"Piping dynamic arguments into xargs {inner_bin} bypasses static path checks.",
                    seg.raw,
                )

        # Pipe-to-shell (e.g. curl ... | sh, base64 -d | bash)
        if seg.pipe_from_prev and exe in _SHELL_BINS:
            return _deny("exec.pipe_to_shell", "critical", f"Piping untrusted stream into {exe} is blocked.", command[:120])

        # Always-destructive system binaries
        if exe in _ALWAYS_DESTRUCTIVE_BINS:
            return _deny("sys.destructive_binary", "critical", f"Destructive system command blocked ({exe}).", seg.raw)

        # dd writing to device or outside workspace
        if exe == "dd":
            for tok in seg.args:
                if tok.startswith("of="):
                    target = tok[3:]
                    info = assess_path(target, cwd, ws)
                    if target.startswith("/dev/") or not info.inside_workspace or info.symlink_escape:
                        return _deny("sys.dd_destructive", "critical", "dd writing to device or outside workspace is blocked.", tok)

        # Direct network exfiltration binaries
        if exe in _NET_EXFIL_BINS:
            return _deny("net.exfiltration_tool", "critical", f"Network transfer/shell tool blocked ({exe}).", seg.raw)

        # Track cd changes across chained segments
        if exe == "cd":
            target = seg.args[0] if seg.args else "~"
            info = assess_path(target, cwd, ws)
            if info.is_sensitive:
                return _deny("path.sensitive_chdir", "high", f"Changing directory into sensitive path blocked ({info.sensitive_reason}).", target)
            cwd = info.resolved
            continue

        # Executable-specific checks
        if exe == "rm":
            dec = _check_rm(seg, cwd, ws, pol)
            if dec:
                return dec
        elif exe == "git":
            dec = _check_git(seg, cwd, ws)
            if dec:
                return dec
        elif exe in _HTTP_CLIENTS:
            dec = _check_http_client(seg, cwd, ws, pol)
            if dec:
                return dec
        elif exe in _INTERPRETERS:
            dec = _check_inline_interpreter(seg)
            if dec:
                return dec
            # Also check if interpreter is reading sensitive file directly (e.g. python3 /etc/shadow)
            for arg in _positional_args(seg.args, value_flags=frozenset({"-c", "-e", "-r", "-m"})):
                info = assess_path(arg, cwd, ws)
                if info.symlink_escape or info.is_sensitive:
                    return _deny("path.sensitive_read", "critical", f"{exe} accessing sensitive/symlink-escaped path blocked.", arg)

        # General path / redirection checks
        dec = _check_segment_paths(seg, cwd, ws, pol)
        if dec:
            return dec

        # If a previous segment left cwd outside workspace, block writes even with relative paths
        if not is_within_workspace(cwd, ws) and exe in _FILE_WRITE_BINS:
            return _deny("fs.outside_workspace_cwd", "high", f"Write command ({exe}) while cwd is outside workspace is blocked.", cwd)

    return _allow()
