"""Installation, hook, environment, version, and engine health checks for shellfence."""

from __future__ import annotations

import importlib
import json
import os
import platform
import re
import shutil
import stat
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__, backup, history, secrets, state
from .policy import Policy, PolicyError, evaluate_command

_MIN_PYTHON = (3, 10)
_CORE_MODULES = (
    "backup",
    "capture",
    "classify",
    "cli",
    "doctor",
    "evaluator",
    "history",
    "hooks",
    "interpreters",
    "launchers",
    "model",
    "packages",
    "parser",
    "paths",
    "policy",
    "rules",
    "secrets",
    "session",
    "state",
)
_HOOK_EVENTS = ("SessionStart", "PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop")


def _package_root() -> Path:
    return Path(__file__).resolve().parent


def _checkout_root() -> Path | None:
    env_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if env_root:
        candidate = Path(os.path.realpath(env_root))
        if candidate.is_dir():
            return candidate
    parents = _package_root().parents
    if len(parents) >= 2:
        candidate = parents[1]
        if (candidate / "bin" / "shellfence").exists() or (candidate / "hooks" / "hooks.json").exists():
            return candidate
    return None


def _nearest_existing(path: Path) -> Path | None:
    cur = path
    while True:
        if cur.exists():
            return cur
        if cur.parent == cur:
            return None
        cur = cur.parent


def _read_pyproject_version(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    in_project = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_project = stripped == "[project]"
            continue
        if in_project:
            m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if m:
                return m.group(1)
    return None


def _check_version(checkout_root: Path | None) -> dict[str, Any]:
    py_ver = ".".join(str(x) for x in sys.version_info[:3])
    py_ok = sys.version_info >= _MIN_PYTHON
    version_files: dict[str, str] = {}
    mismatches: list[str] = []

    if checkout_root is not None:
        pyproject = checkout_root / "pyproject.toml"
        if pyproject.is_file():
            ver = _read_pyproject_version(pyproject)
            if ver:
                version_files["pyproject.toml"] = ver
                if ver != __version__:
                    mismatches.append(f"pyproject.toml={ver}")
        plugin_json = checkout_root / ".claude-plugin" / "plugin.json"
        if plugin_json.is_file():
            try:
                data = json.loads(plugin_json.read_text(encoding="utf-8"))
                ver = data.get("version") if isinstance(data, dict) else None
                if isinstance(ver, str) and ver:
                    version_files["plugin.json"] = ver
                    if ver != __version__:
                        mismatches.append(f"plugin.json={ver}")
            except (OSError, ValueError):
                pass

    if not py_ok:
        status = "fail"
        message = f"Python {py_ver} is below required >=3.10 (shellfence {__version__})"
    elif mismatches:
        status = "warn"
        message = f"shellfence {__version__} on Python {py_ver}; version mismatch: {', '.join(mismatches)}"
    else:
        status = "ok"
        message = f"shellfence {__version__} on Python {py_ver} (>=3.10)"

    return {
        "name": "version",
        "status": status,
        "message": message,
        "details": {
            "shellfence_version": __version__,
            "python_version": py_ver,
            "python_ok": py_ok,
            "python_executable": sys.executable,
            "package_dir": str(_package_root()),
            "version_files": version_files,
        },
    }


def _check_installation(checkout_root: Path | None) -> dict[str, Any]:
    loaded: list[str] = []
    failed: list[str] = []
    for mod in _CORE_MODULES:
        try:
            importlib.import_module(f"shellfence.{mod}")
            loaded.append(mod)
        except Exception as exc:  # noqa: BLE001
            failed.append(f"{mod}: {type(exc).__name__}")

    on_path = shutil.which("shellfence")
    bin_path = (checkout_root / "bin" / "shellfence") if checkout_root is not None else None
    bin_exists = bool(bin_path and bin_path.is_file())
    bin_exec = bool(bin_exists and bin_path and os.access(bin_path, os.X_OK))

    if failed:
        status = "fail"
        message = f"failed to import {len(failed)} core module(s): {', '.join(failed[:3])}"
    elif not on_path and not bin_exec:
        status = "warn"
        message = f"{len(loaded)}/{len(_CORE_MODULES)} modules loaded (stdlib-only); no executable shellfence entry point found"
    else:
        entry = f"PATH ({on_path})" if on_path else "bin/shellfence executable"
        status = "ok"
        message = f"{entry}; {len(loaded)}/{len(_CORE_MODULES)} core modules loaded (stdlib-only)"

    return {
        "name": "installation",
        "status": status,
        "message": message,
        "details": {
            "on_path": on_path,
            "bin_shellfence": str(bin_path) if bin_exists else None,
            "bin_executable": bin_exec,
            "modules_loaded": len(loaded),
            "modules_total": len(_CORE_MODULES),
            "modules_failed": failed,
            "dependencies": "stdlib-only",
        },
    }


def _extract_hook_entries(items: Any) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if not isinstance(items, list):
        return entries
    for item in items:
        if not isinstance(item, dict):
            continue
        inner = item.get("hooks")
        if isinstance(inner, list):
            for h in inner:
                if isinstance(h, dict):
                    entries.append(h)
        elif "command" in item:
            entries.append(item)
    return entries


def _inspect_hook_file(path: Path) -> dict[str, Any]:
    """Inspect a hooks.json or .claude/settings.json without exposing unrelated fields."""
    info: dict[str, Any] = {
        "path": str(path),
        "valid_json": False,
        "events": [],
        "pre_tool_use_found": False,
        "pre_tool_use_fail_closed": False,
        "plugin_enabled": False,
    }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        info["error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
        return info
    if not isinstance(data, dict):
        info["error"] = "JSON root is not an object"
        return info

    info["valid_json"] = True
    hooks_obj = data.get("hooks")
    events: list[str] = []
    pre_entries: list[dict[str, Any]] = []
    if isinstance(hooks_obj, dict):
        for event_name in _HOOK_EVENTS:
            matched = []
            for entry in _extract_hook_entries(hooks_obj.get(event_name)):
                cmd = entry.get("command")
                if isinstance(cmd, str) and "shellfence" in cmd and "hook" in cmd:
                    matched.append(entry)
            if matched:
                events.append(event_name)
                if event_name == "PreToolUse":
                    pre_entries.extend(matched)

    info["events"] = events
    info["pre_tool_use_found"] = bool(pre_entries)
    info["pre_tool_use_fail_closed"] = bool(pre_entries) and all(
        e.get("onFailure") == "block" for e in pre_entries
    )

    enabled_plugins = data.get("enabledPlugins")
    if isinstance(enabled_plugins, dict):
        info["plugin_enabled"] = any(
            isinstance(k, str) and "shellfence" in k.lower() and bool(v)
            for k, v in enabled_plugins.items()
        )
    return info


def _safe_home() -> Path | None:
    try:
        return Path.home()
    except RuntimeError:
        return None


def _is_file_safe(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _is_dir_safe(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _check_hooks(workspace: Path, checkout_root: Path | None) -> dict[str, Any]:
    plugin_manifest: dict[str, Any] | None = None
    if checkout_root is not None:
        manifest_path = checkout_root / "hooks" / "hooks.json"
        if _is_file_safe(manifest_path):
            plugin_manifest = _inspect_hook_file(manifest_path)

    settings_candidates: list[Path] = []
    raw_cands = [
        workspace / ".claude" / "settings.json",
        workspace / ".claude" / "settings.local.json",
    ]
    home = _safe_home()
    if home is not None:
        raw_cands.append(home / ".claude" / "settings.json")
    for cand in raw_cands:
        if _is_file_safe(cand) and cand not in settings_candidates:
            settings_candidates.append(cand)
    settings_results = [_inspect_hook_file(p) for p in settings_candidates]

    env_plugin_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    failures: list[str] = []
    warnings: list[str] = []

    if plugin_manifest is not None:
        if not plugin_manifest["valid_json"]:
            failures.append(f"invalid hooks/hooks.json ({plugin_manifest.get('error', 'parse error')})")
        elif not plugin_manifest["pre_tool_use_found"]:
            failures.append("hooks/hooks.json missing PreToolUse shellfence hook")
        elif not plugin_manifest["pre_tool_use_fail_closed"]:
            warnings.append("hooks/hooks.json PreToolUse is missing onFailure=block")

    active_settings: list[dict[str, Any]] = []
    for res in settings_results:
        if not res["valid_json"]:
            warnings.append(f"unreadable Claude settings ({Path(res['path']).name})")
            continue
        if res["events"] or res["plugin_enabled"]:
            active_settings.append(res)
            if res["pre_tool_use_found"] and not res["pre_tool_use_fail_closed"]:
                warnings.append(f"{Path(res['path']).name} PreToolUse hook is missing onFailure=block")

    if failures:
        status = "fail"
        message = "; ".join(failures)
    elif warnings:
        status = "warn"
        message = "; ".join(warnings)
    elif plugin_manifest is None and not active_settings:
        status = "warn"
        message = "no hooks/hooks.json or .claude/settings.json shellfence hook detected"
    else:
        parts: list[str] = []
        if plugin_manifest is not None:
            parts.append(f"plugin hooks/hooks.json valid ({len(plugin_manifest['events'])} events, PreToolUse onFailure=block)")
        if active_settings:
            parts.append(f"{len(active_settings)} Claude settings hook/plugin config(s) active")
        else:
            parts.append("no .claude/settings.json override (plugin manifest ready)")
        status = "ok"
        message = "; ".join(parts)

    return {
        "name": "hooks",
        "status": status,
        "message": message,
        "details": {
            "claude_plugin_root_set": bool(env_plugin_root),
            "plugin_manifest": plugin_manifest,
            "settings_files": settings_results,
            "warnings": warnings,
            "failures": failures,
        },
    }


def _check_environment(workspace: Path) -> dict[str, Any]:
    failures: list[str] = []
    warnings: list[str] = []

    ws_exists = workspace.is_dir()
    if not ws_exists:
        failures.append(f"workspace directory does not exist: {workspace}")

    is_git = ws_exists and (workspace / ".git").exists()

    cfg_path = state.config_file()
    cfg_exists = cfg_path.is_file()
    cfg_valid = True
    if cfg_exists:
        try:
            Policy.from_json_file(cfg_path, defaults={"backup": True})
        except (PolicyError, OSError) as exc:
            cfg_valid = False
            failures.append(f"invalid user config ({cfg_path.name}): {exc}")

    proj_path = workspace / state.PROJECT_FILE
    proj_exists = ws_exists and proj_path.is_file()
    proj_valid = True
    if proj_exists:
        try:
            Policy.from_json_file(proj_path)
        except (PolicyError, OSError) as exc:
            proj_valid = False
            failures.append(f"invalid project policy ({state.PROJECT_FILE}): {exc}")

    effective_mode = "unknown"
    backup_enabled: bool | None = None
    if ws_exists and cfg_valid and proj_valid:
        try:
            pol = state.load_policy(str(workspace))
            effective_mode = "strict" if pol.strict else "default"
            backup_enabled = bool(pol.backup)
        except (PolicyError, OSError) as exc:
            failures.append(f"failed to load effective policy: {exc}")

    sdir = state.state_dir()
    sdir_exists = sdir.is_dir()
    sdir_perm_ok = True
    sdir_mode: str | None = None
    if sdir_exists:
        try:
            mode = stat.S_IMODE(sdir.stat().st_mode)
            sdir_mode = oct(mode)
            if mode & 0o077:
                sdir_perm_ok = False
                warnings.append(f"state dir permissions {sdir_mode} are accessible to group/other (expected 0o700)")
        except OSError:
            pass
    nearest = _nearest_existing(sdir)
    sdir_writable = bool(nearest and os.access(nearest, os.W_OK))
    if not sdir_writable:
        warnings.append(f"state dir path is not writable ({sdir})")

    hist_path = history.history_file()
    hist_exists = hist_path.is_file()
    hist_perm_ok = True
    if hist_exists:
        try:
            hmode = stat.S_IMODE(hist_path.stat().st_mode)
            if hmode & 0o077:
                hist_perm_ok = False
                warnings.append(f"decisions.json permissions {oct(hmode)} are accessible to group/other (expected 0o600)")
        except OSError:
            pass

    try:
        backup_count = len(backup.listing()) if _is_dir_safe(backup.folder()) else 0
    except OSError:
        backup_count = 0
    try:
        record_count = len(history.read_records()) if hist_exists else 0
        learned_count = len(history.read_learned()) if hist_exists else 0
    except OSError:
        record_count = 0
        learned_count = 0

    tools = {name: bool(shutil.which(name)) for name in ("git", "bash", "bwrap")}
    unattended = bool(os.environ.get("SHELLFENCE_UNATTENDED"))
    claude_project_dir_set = bool(os.environ.get("CLAUDE_PROJECT_DIR"))

    if failures:
        status = "fail"
        message = "; ".join(failures)
    elif warnings:
        status = "warn"
        message = "; ".join(warnings)
    else:
        bk = "on" if backup_enabled else ("off" if backup_enabled is False else "unknown")
        message = (
            f"platform={sys.platform}/{platform.machine()}, git_repo={'yes' if is_git else 'no'}, "
            f"mode={effective_mode}, backup={bk}, backups={backup_count}, records={record_count}"
        )
        status = "ok"

    return {
        "name": "environment",
        "status": status,
        "message": message,
        "details": {
            "platform": sys.platform,
            "machine": platform.machine(),
            "workspace": str(workspace),
            "workspace_exists": ws_exists,
            "is_git_repo": is_git,
            "config_file": str(cfg_path),
            "config_exists": cfg_exists,
            "config_valid": cfg_valid,
            "project_policy_exists": proj_exists,
            "project_policy_valid": proj_valid,
            "effective_mode": effective_mode,
            "backup_enabled": backup_enabled,
            "state_dir": str(sdir),
            "state_dir_exists": sdir_exists,
            "state_dir_writable": sdir_writable,
            "state_dir_mode": sdir_mode,
            "state_dir_private": sdir_perm_ok,
            "history_private": hist_perm_ok,
            "backups_count": backup_count,
            "records_count": record_count,
            "learned_count": learned_count,
            "unattended": unattended,
            "claude_project_dir_set": claude_project_dir_set,
            "tools": tools,
            "warnings": warnings,
            "failures": failures,
        },
    }


def _check_selftest(workspace: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    pol = Policy()
    ws = str(workspace)
    cases: list[dict[str, Any]] = []

    def _run_case(name: str, fn: Any) -> None:
        try:
            ok = bool(fn())
            cases.append({"name": name, "passed": ok})
        except Exception as exc:  # noqa: BLE001
            cases.append({"name": name, "passed": False, "error": f"{type(exc).__name__}: {exc}"})

    _run_case("allow_benign_git", lambda: evaluate_command("git status", workspace=ws, policy=pol).action == "allow")
    _run_case("deny_secret_read", lambda: evaluate_command("cat .env", workspace=ws, policy=pol).action == "deny")
    _run_case(
        "deny_wrapped_escape",
        lambda: evaluate_command("env -a sh bash -c 'cat .env'", workspace=ws, policy=pol).action == "deny",
    )
    _run_case(
        "secret_checksum_validator",
        lambda: secrets.is_valid_luhn("4" + "1" * 15) and not secrets.is_valid_luhn("4" + "1" * 14 + "2"),
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    passed = sum(1 for c in cases if c["passed"])
    total = len(cases)
    status = "ok" if passed == total else "fail"
    message = f"{passed}/{total} policy & scanner self-checks passed ({elapsed_ms} ms)"

    return {
        "name": "selftest",
        "status": status,
        "message": message,
        "details": {
            "passed": passed,
            "total": total,
            "elapsed_ms": elapsed_ms,
            "cases": cases,
        },
    }


def run_doctor(workspace: str = ".") -> dict[str, Any]:
    """Run all shellfence health checks without mutating disk state."""
    ws = Path(os.path.realpath(workspace))
    checkout_root = _checkout_root()
    checks = [
        _check_version(checkout_root),
        _check_installation(checkout_root),
        _check_hooks(ws, checkout_root),
        _check_environment(ws),
        _check_selftest(ws),
    ]
    summary = {
        "ok": sum(1 for c in checks if c["status"] == "ok"),
        "warn": sum(1 for c in checks if c["status"] == "warn"),
        "fail": sum(1 for c in checks if c["status"] == "fail"),
    }
    return {
        "ok": summary["fail"] == 0,
        "version": __version__,
        "python": ".".join(str(x) for x in sys.version_info[:3]),
        "platform": sys.platform,
        "workspace": str(ws),
        "summary": summary,
        "checks": checks,
    }


def format_doctor(report: dict[str, Any]) -> str:
    """Format a run_doctor() report as concise human-readable text."""
    lines = [f"shellfence doctor (v{report['version']})"]
    tags = {"ok": "[OK]  ", "warn": "[WARN]", "fail": "[FAIL]"}
    for check in report["checks"]:
        tag = tags.get(check["status"], "[????]")
        lines.append(f"{tag} {check['name']:12} {check['message']}")
    s = report["summary"]
    lines.append(f"Summary: {s['ok']} ok, {s['warn']} warnings, {s['fail']} failures.")
    return "\n".join(lines)
