"""Workspace boundary canonicalization, symlink resolution, and sensitive path checks."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

SENSITIVE_DIR_PARTS = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".azure",
        ".gcloud",
    }
)

SENSITIVE_FILENAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        ".netrc",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        "credentials.json",
        "auth.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "shadow",
        "sudoers",
    }
)

SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx")

SAFE_ENV_TEMPLATES = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
    }
)

SENSITIVE_ABSOLUTE_PREFIXES = (
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/cron",
    "/etc/systemd",
    "/proc/self/environ",
    "/root",
)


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


def canonicalize_target(raw_path: str, cwd: str) -> tuple[str, bool]:
    """Resolve symlinks (including parent directories of non-existent targets)."""
    expanded = expand_path_vars(raw_path)
    joined = expanded if os.path.isabs(expanded) else os.path.join(cwd, expanded)
    lexical = os.path.normpath(joined)
    resolved = os.path.realpath(joined)
    symlink_escape = lexical != resolved
    return resolved, symlink_escape


def is_within_workspace(resolved_path: str, workspace_root: str) -> bool:
    """Return True iff resolved_path equals or lies inside canonicalized workspace_root."""
    root = os.path.realpath(workspace_root)
    try:
        return os.path.commonpath([root, resolved_path]) == root
    except ValueError:
        return False


def check_sensitive_path(raw_path: str, resolved_path: str) -> tuple[bool, str | None]:
    """Identify high-value credential, secret, and system paths."""
    norm_raw = expand_path_vars(raw_path)
    for candidate in (norm_raw, resolved_path):
        for prefix in SENSITIVE_ABSOLUTE_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return True, f"sensitive_system_path:{prefix}"

        p = Path(candidate)
        name = p.name
        lower_name = name.lower()

        if lower_name in SAFE_ENV_TEMPLATES:
            continue
        if lower_name == ".env" or lower_name.startswith(".env."):
            return True, f"env_file:{name}"
        if lower_name in SENSITIVE_FILENAMES:
            return True, f"sensitive_file:{name}"
        if lower_name.endswith(SENSITIVE_SUFFIXES):
            return True, f"private_key_material:{name}"
        if ".docker" in p.parts and lower_name == "config.json":
            return True, "docker_credentials"
        for part in p.parts:
            if part in SENSITIVE_DIR_PARTS:
                return True, f"sensitive_dir:{part}"

    return False, None


def assess_path(raw_path: str, cwd: str, workspace_root: str) -> PathAssessment:
    """Resolve and evaluate a filesystem path against workspace and sensitivity rules."""
    resolved, symlink_changed = canonicalize_target(raw_path, cwd)
    inside = is_within_workspace(resolved, workspace_root)
    sensitive, reason = check_sensitive_path(raw_path, resolved)

    # Specifically flag symlinks whose lexical form looked inside workspace but resolved outside.
    expanded = expand_path_vars(raw_path)
    joined = expanded if os.path.isabs(expanded) else os.path.join(cwd, expanded)
    lexical = os.path.normpath(joined)
    lexical_inside = is_within_workspace(lexical, workspace_root)
    symlink_escape = symlink_changed and lexical_inside and not inside

    return PathAssessment(
        raw=raw_path,
        resolved=resolved,
        inside_workspace=inside,
        is_sensitive=sensitive,
        sensitive_reason=reason,
        symlink_escape=symlink_escape,
    )
