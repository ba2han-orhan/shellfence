"""What shellfence remembers between commands: approvals, notes for the summary, and the user's settings.

Everything lives in the user's own state folder. Checked commands may not write there.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

from .model import Decision, Policy
from .paths import check_sensitive_path, is_system_path, is_within_workspace

PROJECT_FILE = ".shellfence.json"
# System settings that a person may open for a project by name. Nothing here runs at login.
_SYSTEM_GRANT_RE = re.compile(r"/sys/[^/]+/.+|/proc/sys/(?:vm|net)(?:/.*)?|/opt/[^/]+(?:/.*)?|/etc/(?:tlp|thermald|tuned|auto-cpufreq)[^/]*(?:/.*)?")
_NO_COMMAND_GRANT = frozenset("sh bash zsh dash env sudo doas su eval exec xargs python python3 node perl ruby php rm dd curl wget git docker podman ssh scp nc".split())


def state_dir() -> Path:
    return Path(os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")) / "shellfence"


def config_file() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")) / "shellfence" / "config.json"


def _project_file(workspace: str) -> Path:
    return state_dir() / "projects" / (hashlib.sha256(workspace.encode("utf-8", "surrogatepass")).hexdigest()[:24] + ".json")


def session_file(session: str) -> Path:
    name = session if re.fullmatch(r"[\w-]{1,80}", session) else hashlib.sha256(session.encode("utf-8", "surrogatepass")).hexdigest()
    return state_dir() / "sessions" / f"{name}.json"


def read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except ValueError:
        return {}  # forgetting an approval only means asking again
    return data if isinstance(data, dict) else {}


@contextlib.contextmanager
def edit(path: Path) -> Iterator[dict[str, Any]]:
    """Change one state file while other tool calls may do the same."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    with open(path.with_suffix(".lock"), "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = read(path)
        yield data
        temp = path.with_suffix(".new")
        temp.touch(mode=0o600)
        with contextlib.suppress(OSError):
            os.chmod(temp, 0o600)
        temp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(temp, path)


def _strings(data: dict[str, Any], key: str) -> tuple[str, ...]:
    value = data.get(key)
    return tuple(v for v in value if isinstance(v, str) and v) if isinstance(value, list) else ()


def load_policy(workspace: str, session: str = "", own: Path | None = None) -> Policy:
    """Defaults, then the user's settings, then stricter project settings, then approvals."""
    given = own is not None
    own = own or config_file()
    policy = Policy.from_json_file(own, defaults={"backup": True}) if given or own.exists() else Policy(backup=True)
    shared = Path(workspace) / PROJECT_FILE
    if shared.exists():
        # This file comes with the repository, so it may add limits but never remove one.
        extra = Policy.from_json_file(shared)
        policy = replace(policy, strict=policy.strict or extra.strict, extra_denied_paths=policy.extra_denied_paths + extra.extra_denied_paths)
    for data in (read(_project_file(workspace)), read(session_file(session)) if session else {}):
        policy = replace(
            policy,
            trusted_paths=policy.trusted_paths + _strings(data, "paths"),
            allowed_commands=policy.allowed_commands + _strings(data, "commands"),
            allowed_hosts=policy.allowed_hosts + _strings(data, "hosts"),
        )
    guarded = (str(state_dir()), os.path.realpath(state_dir()), str(config_file().parent), os.path.realpath(config_file().parent))
    decisions = state_dir() / "decisions.json"
    private = (str(decisions), os.path.realpath(decisions))
    return replace(policy, protected_paths=policy.protected_paths + guarded, extra_denied_paths=policy.extra_denied_paths + private)


def refused_path(path: str, workspace: str) -> str | None:
    """Why this folder can never be opened for a project, or None."""
    real = os.path.realpath(os.path.expanduser(path))
    home = os.path.realpath(os.path.expanduser("~"))
    if not os.path.isabs(os.path.expanduser(path)):
        return "use a full path"
    if check_sensitive_path(real, real, workspace)[0]:
        return "it holds credentials or protected system files"
    if is_within_workspace(home, real) or is_within_workspace(str(state_dir()), real) or is_within_workspace(str(config_file()), real):
        return "it is too broad"
    if os.path.dirname(real) == home and os.path.basename(real).startswith("."):
        return "it is too broad"
    if real in ("/tmp", "/var/tmp"):
        return "it is shared by every user"
    if is_system_path(real) and not _SYSTEM_GRANT_RE.fullmatch(real):
        return "it is part of the operating system"
    return None


def refused_command(command: str) -> str | None:
    words = command.split()
    if len(words) < 2:
        return "name the program and what it does, for example: systemctl restart tlp"
    if os.path.basename(words[0]) in _NO_COMMAND_GRANT or re.search(r"[;&|<>$`(){}*?\n]", command):
        return "it could start anything"
    return None


def folder_of(path: str, workspace: str) -> str | None:
    """The folder an approval for this path should cover: its repository, or the folder it is in."""
    home = os.path.realpath(os.path.expanduser("~"))
    start = path if os.path.isdir(path) else os.path.dirname(path)
    cur = start
    while cur != "/" and cur != home:
        if os.path.lexists(os.path.join(cur, ".git")):
            start = cur
            break
        cur = os.path.dirname(cur)
    deep = is_within_workspace(start, home) and len(os.path.relpath(start, home).split("/")) >= 2
    scratch = start.startswith(("/tmp/", "/var/tmp/"))
    return start if (deep or scratch) and not is_system_path(start) and refused_path(start, workspace) is None else None


def grants_for(asks: list[Decision], workspace: str) -> dict[str, list[str]]:
    """What one approval opens for the rest of the conversation."""
    out: dict[str, list[str]] = {"paths": [], "commands": [], "hosts": []}
    for dec in asks:
        kind, value = dec.scope
        if kind == "path":
            folder = folder_of(value, workspace)
            if folder:
                out["paths"].append(folder)
        elif kind == "command" and "$?" not in value and refused_command(value) is None:
            out["commands"].append(value)
        elif kind == "host" and value:
            out["hosts"] += value.split()
    return {k: sorted(set(v)) for k, v in out.items()}


def merge(data: dict[str, Any], grants: dict[str, list[str]]) -> None:
    for key in ("paths", "commands", "hosts", "exact", "written"):
        if grants.get(key):
            data[key] = sorted({*_strings(data, key), *grants[key]})


def written_paths(session: str) -> frozenset[str]:
    """Files created or modified during this conversation."""
    return frozenset(_strings(read(session_file(session)), "written"))


def add_written(session: str, paths: Iterable[str]) -> None:
    """Remember files written during this conversation so running them inspects their contents."""
    items = [p for p in dict.fromkeys(paths) if isinstance(p, str) and p]
    if not items:
        return
    with edit(session_file(session)) as data:
        merge(data, {"written": items})


def save_project_grants(workspace: str, grants: dict[str, list[str]]) -> None:
    with edit(_project_file(workspace)) as data:
        data["workspace"] = workspace
        merge(data, grants)


def project_grants(workspace: str) -> dict[str, Any]:
    return read(_project_file(workspace))


def forget_project(workspace: str) -> None:
    _project_file(workspace).unlink(missing_ok=True)


def fingerprint(tool: str, data: dict[str, Any], cwd: str) -> str:
    kept = {k: v for k, v in data.items() if k != "description"}
    return hashlib.sha256(json.dumps([tool, kept, cwd], sort_keys=True).encode()).hexdigest()


def clean_sessions(days: int = 14) -> None:
    folder = state_dir() / "sessions"
    for item in folder.iterdir() if folder.is_dir() else ():
        with contextlib.suppress(OSError):
            if item.stat().st_mtime < time.time() - days * 86400:
                item.unlink()


