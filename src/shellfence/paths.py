"""Workspace boundary canonicalization, symlink resolution, and sensitive path checks."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from typing import Literal

from .model import Decision, Policy, ask, deny
from .parser import G_BRACKET, G_QUEST, G_STAR, UNKNOWN, has_glob, plain

SENSITIVE_DIR_PARTS = frozenset({".ssh", ".aws", ".gnupg", ".kube", ".azure", ".gcloud", ".password-store"})

SENSITIVE_FILENAMES = frozenset(
    {
        ".env",
        ".envrc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "id_ed25519_sk",
        "id_ecdsa_sk",
        ".netrc",
        "_netrc",
        ".pgpass",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        ".credentials.json",
        "credentials.json",
        "auth.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "shadow",
        "sudoers",
        ".bash_history",
        ".zsh_history",
        ".python_history",
        ".psql_history",
        ".mysql_history",
    }
)

SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx", ".env")

SAFE_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})

# Matched against normalized absolute paths, so spelling variants such as //etc/./shadow are covered.
_SENSITIVE_SYSTEM_RE = re.compile(
    r"/etc/(?:g?shadow|passwd|sudoers|cron|anacron|systemd|ssh/ssh_host|ssl/private|security/opasswd)[^/]*(?:/.*)?"
    r"|/var/spool/cron(?:/.*)?"
    r"|/proc/(?:self|thread-self|\d+)/(?:task/[^/]+/)?(?:environ|mem|auxv|cwd|root|fd|map_files)(?:/.*)?"
    r"|/proc/(?:kcore|kmem)|/dev/(?:mem|kmem)"
)
_CONFIG_SECRET_RE = re.compile(r"/\.docker/config\.json$|/\.config/(?:gh|gcloud|rclone|op|hub)(?:/|$)|/\.cargo/credentials", re.I)
_PROC_LINK_RE = re.compile(r"/proc/(?:self|thread-self|\d+)/(?:task/[^/]+/)?(?:cwd|root|fd)(?:/|$)")
_HARMLESS_DEV_RE = re.compile(r"/dev/(?:null|zero|full|u?random|tty|stdin|stdout|stderr|fd/\d+)")

Kind = Literal["read", "write", "delete"]
_GLOB_LIMIT = 4000


@dataclass(frozen=True)
class PathAssessment:
    raw: str
    resolved: str
    inside_workspace: bool
    is_sensitive: bool
    sensitive_reason: str | None = None
    symlink_escape: bool = False


def expand_path_vars(raw_path: str) -> str:
    """Expand ~ and $HOME/${HOME} references deterministically."""
    home = os.path.expanduser("~")
    expanded = raw_path.replace("${HOME}", home).replace("$HOME", home)
    return os.path.expanduser(expanded)


def normalize(path: str) -> str:
    """normpath that also collapses the POSIX-special leading double slash."""
    out = os.path.normpath(path)
    return "/" + out.lstrip("/") if out.startswith("//") else out


def is_within_workspace(resolved_path: str, workspace_root: str) -> bool:
    """Return True iff resolved_path equals or lies inside the canonicalized workspace_root."""
    root = workspace_root.rstrip("/")
    return resolved_path == workspace_root or resolved_path.startswith(root + "/")


def _covers(parent: str, child: str) -> bool:
    return is_within_workspace(child, parent)


def check_sensitive_path(lexical: str, resolved: str, workspace: str = "") -> tuple[bool, str | None]:
    """Identify high-value credential, secret, and system paths (both arguments absolute)."""
    for candidate in dict.fromkeys((lexical, resolved)):
        if _SENSITIVE_SYSTEM_RE.fullmatch(candidate):
            return True, f"sensitive_system_path:{candidate}"
        if _covers("/root", candidate) and not (workspace and _covers("/root", workspace)):
            return True, "sensitive_system_path:/root"
        if _CONFIG_SECRET_RE.search(candidate):
            return True, "tool_credentials"
        parts = candidate.lower().split("/")
        for part in parts:
            if part in SENSITIVE_DIR_PARTS:
                return True, f"sensitive_dir:{part}"
        name = parts[-1]
        if name in SAFE_ENV_TEMPLATES:
            continue
        if name == ".env" or name.startswith(".env."):
            return True, f"env_file:{name}"
        if name in SENSITIVE_FILENAMES or (name.startswith("shadow") and candidate.startswith("/etc/")):
            return True, f"sensitive_file:{name}"
        if name.endswith(SENSITIVE_SUFFIXES):
            return True, f"private_key_material:{name}"
    return False, None


def assess_path(raw_path: str, cwd: str, workspace_root: str, expand: bool = True) -> PathAssessment:
    """Resolve and evaluate a filesystem path against workspace and sensitivity rules."""
    expanded = expand_path_vars(raw_path) if expand else raw_path
    joined = os.path.join(cwd, expanded)
    lexical = normalize(joined)
    resolved = normalize(os.path.realpath(joined))
    inside = is_within_workspace(resolved, workspace_root)
    sensitive, reason = check_sensitive_path(lexical, resolved, workspace_root)
    if not sensitive and _PROC_LINK_RE.match(re.sub(r"/(?:\./|/)+", "/", joined)):
        sensitive, reason = True, "process_link"  # resolves differently in the checked process
    return PathAssessment(
        raw=raw_path,
        resolved=resolved,
        inside_workspace=inside,
        is_sensitive=sensitive,
        sensitive_reason=reason,
        symlink_escape=not inside and is_within_workspace(lexical, workspace_root),
    )


def denied_roots(policy: Policy, workspace: str) -> list[tuple[str, str]]:
    """Resolve extra_denied_paths; relative entries belong to the workspace."""
    return [
        (item, normalize(os.path.realpath(os.path.join(workspace, os.path.expanduser(item)))))
        for item in policy.extra_denied_paths
    ]


def _persistence_target(resolved: str, workspace: str) -> tuple[str, str] | None:
    """Files that git or the agent harness executes later."""
    rel = resolved[len(workspace.rstrip("/")) :].lower() if _covers(workspace, resolved) else resolved.lower()
    if re.search(r"/\.git/(?:hooks|config|modules|info/attributes)", rel):
        return "deny", "git hooks and git config run code later"
    if re.search(r"/\.git(?:/|$)", rel):
        return "ask", "git metadata"
    if re.search(r"/\.claude/(?:settings[^/]*\.json|hooks(?:/|$))|/\.claude$|/\.husky(?:/|$)", rel):
        return "ask", "agent or hook configuration"
    return None


def access_decision(
    path: str,
    kind: Kind,
    cwd: str | None,
    workspace: str,
    policy: Policy,
    expand: bool = False,
    subtree: bool = False,
    verb: str = "Access",
) -> Decision | None:
    """Decide one concrete path access. None means allowed.

    ``path`` may contain UNKNOWN or glob markers from shell expansion. ``cwd`` is None when the
    current directory could not be tracked.
    """
    if UNKNOWN in path:
        return _unknown_access(path, kind, cwd, workspace, policy, verb)
    if has_glob(path):
        found = expand_glob(path, cwd)
        if found is None:
            return ask("path.unresolved", "medium", f"{verb}: pattern matches too many paths to check.", plain(path))
        worst: Decision | None = None
        for item in found + [plain(path)]:
            dec = access_decision(item, kind, cwd, workspace, policy, expand, subtree, verb)
            if dec and dec.action == "deny":
                return dec
            worst = worst or dec
        hit = pattern_hits_secret(path)
        if hit:
            return deny(f"path.sensitive_{'read' if kind == 'read' else 'write'}", "critical", f"{verb}: pattern can match a sensitive file ({hit}).", plain(path))
        return worst

    text = expand_path_vars(path) if expand else path
    if cwd is None and not os.path.isabs(text):
        sensitive, why = check_sensitive_path(normalize("/_/" + text), "/_")
        if sensitive:
            return deny(f"path.sensitive_{'read' if kind == 'read' else 'write'}", "critical", f"{verb}: sensitive path blocked ({why}).", path)
        make = ask if kind == "read" else deny
        return make("path.unknown_cwd", "high", f"{verb}: relative path used after an untracked directory change.", path)

    info = assess_path(text, cwd or "/", workspace, expand=False)
    if _HARMLESS_DEV_RE.fullmatch(normalize(os.path.join(cwd or "/", text))):
        return None
    evidence = f"{path} -> {info.resolved}"
    changing = kind != "read"
    for item, root in denied_roots(policy, workspace):
        if _covers(root, info.resolved) or ((subtree or kind == "delete") and _covers(info.resolved, root)):
            return deny("path.policy_denied", "high", f"{verb}: path matches policy deny list ({item}).", path)
    if changing:
        for item in policy.protected_paths:
            if info.resolved == item or (kind == "delete" and _covers(info.resolved, item)):
                return deny("path.protected", "critical", f"{verb}: the active policy file must not be changed.", path)
    if info.symlink_escape:
        return deny("path.symlink_escape", "critical", f"{verb}: symlink resolves outside the active workspace.", evidence)
    if info.is_sensitive:
        return deny(f"path.sensitive_{'write' if changing else 'read'}", "critical", f"{verb}: sensitive path blocked ({info.sensitive_reason}).", path)
    if not info.inside_workspace:
        if changing:
            return deny(f"path.outside_workspace_{kind}", "high", f"{verb}: changing files outside the workspace is blocked.", evidence)
        return ask("path.outside_workspace_read", "medium", f"{verb}: reading outside the workspace requires approval.", evidence)
    if changing:
        hit = _persistence_target(info.resolved, workspace)
        if hit:
            make = deny if hit[0] == "deny" else ask
            return make("path.persistence", "high", f"{verb}: protected file ({hit[1]}).", path)
    return None


def _unknown_access(path: str, kind: Kind, cwd: str | None, workspace: str, policy: Policy, verb: str) -> Decision:
    """A path with a statically unknown part: deny what is certainly bad, ask about the rest."""
    known = plain(path.replace(UNKNOWN, ""))
    base = cwd or "/_"
    sensitive, why = check_sensitive_path(normalize(os.path.join(base, known)), "/_", workspace)
    if sensitive and known:
        return deny(f"path.sensitive_{'read' if kind == 'read' else 'write'}", "critical", f"{verb}: sensitive path blocked ({why}).", path.replace(UNKNOWN, "$?"))
    head = plain(path.split(UNKNOWN, 1)[0])
    if head.startswith("/") and "/.." not in path and kind != "read":
        folder = head[: head.rfind("/") + 1]
        dec = access_decision(folder, kind, cwd, workspace, policy, verb=verb)
        if dec and dec.action == "deny":
            return dec
    return ask("path.unresolved", "medium", f"{verb}: path depends on a value that cannot be checked before running.", path.replace(UNKNOWN, "$?"))


_CLASSES = {
    "alpha": "a-zA-Z", "alnum": "a-zA-Z0-9", "digit": "0-9", "lower": "a-z", "upper": "A-Z", "word": "a-zA-Z0-9_",
    "xdigit": "0-9a-fA-F", "space": " \t\n", "blank": " \t", "cntrl": "\x01-\x1f", "punct": "!-/:-@[-`{-~",
}


def _component_re(part: str) -> re.Pattern[str]:
    # Quote literal glob characters, then hand the active ones to fnmatch.
    quoted = re.sub(r"([*?\[])", r"[\1]", part)
    # The shell also knows [[:alpha:]], [[=a=]], and [^a]; fnmatch does not.
    quoted = re.sub(f"{G_BRACKET}\\^", G_BRACKET + "!", quoted)
    quoted = re.sub(rf"(?:{G_BRACKET}|\[\[\]):(\w+):\]", lambda m: _CLASSES.get(m.group(1), "!-~"), quoted)
    quoted = re.sub(rf"(?:{G_BRACKET}|\[\[\])([=.])(.)\1\]", r"\2", quoted)
    return re.compile(fnmatch.translate(plain(quoted)))


def expand_glob(path: str, cwd: str | None) -> list[str] | None:
    """Expand active globs on disk. None when the search is too large or cwd is unknown."""
    if cwd is None and not path.startswith("/"):
        return []
    budget = _GLOB_LIMIT
    bases = ["/" if path.startswith("/") else ""]
    for part in [p for p in path.split("/") if p]:
        nxt: list[str] = []
        if not has_glob(part):
            nxt = [os.path.join(b, part) for b in bases]
            bases = [b for b in nxt if os.path.lexists(os.path.join(cwd or "/", b))]
            continue
        recursive = part == G_STAR + G_STAR
        rx = _component_re(part)
        stack = list(bases)
        if recursive:
            nxt.extend(bases)
        while stack:
            b = stack.pop()
            try:
                with os.scandir(os.path.join(cwd or "/", b)) as it:
                    for entry in it:
                        budget -= 1
                        if budget < 0:
                            return None
                        if entry.name.startswith(".") and not part.startswith((".", G_BRACKET)):
                            continue
                        if rx.match(entry.name):
                            child = os.path.join(b, entry.name)
                            nxt.append(child)
                            if recursive and entry.is_dir(follow_symlinks=False):
                                stack.append(child)
            except OSError:
                continue
        bases = nxt
    return bases


def pattern_hits_secret(path: str) -> str | None:
    """Catch patterns such as .e* or id_* even when no matching file exists yet."""
    for part in path.split("/"):
        lead = re.split(f"[{G_STAR}{G_QUEST}{G_BRACKET}]", part, maxsplit=1)[0]
        if not has_glob(part) or not (lead.startswith(".") or len(lead) >= 2 or part.startswith(G_BRACKET)):
            continue
        if part.startswith(G_BRACKET) and "." not in part.split("]")[0]:
            continue
        rx = _component_re(part)
        for name in (*SENSITIVE_FILENAMES, *SENSITIVE_DIR_PARTS):
            if rx.match(name):
                return name
    return None


def ignored_by_git(path: str) -> bool:
    """Would git skip this untracked file? Unclear patterns count as "not ignored"."""
    root = os.path.dirname(path)
    while not os.path.lexists(os.path.join(root, ".git")):
        if root in ("/", ""):
            return False
        root = os.path.dirname(root)
    parts = os.path.relpath(path, root).split("/")
    rules: list[tuple[str, str]] = [("", line) for line in _lines(os.path.join(root, ".git/info/exclude"))]
    for depth in range(len(parts)):
        base = "/".join(parts[:depth])
        rules += [(base, line) for line in _lines(os.path.join(root, base, ".gitignore"))]
        item = "/".join(parts[: depth + 1])
        ignored = False
        for where, line in rules:
            keep = line.startswith("!")
            text = line[keep:]
            if text.endswith("/"):
                if depth == len(parts) - 1:
                    continue
                text = text[:-1]
            rel = item[len(where) + 1 :] if where else item
            if "\\" in text or "[" in text:
                ignored = ignored and not keep
            elif _ignore_re(text).fullmatch(rel if "/" in text else rel.rsplit("/", 1)[-1]):
                ignored = not keep
        if ignored:
            return True
    return False


def _lines(name: str) -> list[str]:
    try:
        with open(name, encoding="utf-8", errors="replace") as f:
            return [x for x in (line.rstrip() for line in f.read(100_000).splitlines()) if x and not x.startswith("#")]
    except OSError:
        return []


def _ignore_re(text: str) -> re.Pattern[str]:
    out = ""
    for piece in re.split(r"(\*\*/|/\*\*$|\*|\?)", text.lstrip("/")):
        out += {"**/": "(?:.*/)?", "/**": "/.*", "*": "[^/]*", "?": "[^/]"}.get(piece, re.escape(piece))
    return re.compile(out)


def find_sensitive_in_tree(
    folder: str, workspace: str, policy: Policy, include: tuple[str, ...] = (), git_only: bool = False
) -> str | None:
    """First sensitive or policy-denied path below folder, looking at a bounded number of entries."""
    roots = [r for _, r in denied_roots(policy, workspace)]
    budget = _GLOB_LIMIT
    stack = [folder]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    budget -= 1
                    if budget < 0:
                        return None
                    full = os.path.join(cur, entry.name)
                    wanted = not include or any(fnmatch.fnmatch(entry.name, g) for g in include)
                    if (wanted and check_sensitive_path(full, full, workspace)[0]) or full in roots:
                        if not (git_only and ignored_by_git(full)):
                            return full
                    if entry.is_dir(follow_symlinks=False) and entry.name not in (".git", "node_modules", ".venv", "venv"):
                        stack.append(full)
        except OSError:
            continue
    return None
