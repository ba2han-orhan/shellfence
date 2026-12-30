"""Copies of files made just before a command deletes them, and the way back."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import time
from collections.abc import Iterator
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from .model import Loss
from .rules import REGENERABLE
from .state import state_dir

MAX_BYTES = 200_000_000
MAX_FILES = 10_000
KEEP_DAYS = 30
KEEP_BYTES = 2_000_000_000


class BackupError(Exception):
    pass


def folder() -> Path:
    return state_dir() / "backups"


def _entries(loss: Loss) -> Iterator[tuple[str, os.stat_result]]:
    """Every file, link, and folder below the path, without following links."""
    if loss.overwrite:
        info = os.lstat(loss.path)
        if stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            yield loss.path, info
        return
    stack = [loss.path]
    while stack:
        cur = stack.pop()
        info = os.lstat(cur)
        yield cur, info
        if stat.S_ISDIR(info.st_mode):
            for name in sorted(os.listdir(cur)):
                if name in REGENERABLE or (loss.repo and name == ".git"):
                    continue
                stack.append(os.path.join(cur, name))


def save(losses: tuple[Loss, ...], command: str, workspace: str) -> str:
    """Copy everything the command would delete. Raises BackupError when that is not possible."""
    found: dict[str, os.stat_result] = {}
    overwrites: set[str] = set()
    size = 0
    try:
        for loss in losses:
            for path, info in _entries(loss):
                if loss.names and not stat.S_ISDIR(info.st_mode) and not any(fnmatch(os.path.basename(path), n) for n in loss.names):
                    continue
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                    raise BackupError(f"{path} is not an ordinary file")
                if loss.overwrite:
                    overwrites.add(path)
                if path not in found:
                    found[path] = info
                    size += info.st_size if stat.S_ISREG(info.st_mode) else 0
                if size > MAX_BYTES or len(found) > MAX_FILES:
                    raise BackupError("it is too large to back up")
        name = time.strftime("%Y%m%d-%H%M%S-") + os.urandom(3).hex()
        base = folder() / name
        base.mkdir(parents=True, mode=0o700)
        for d in (base, base.parent, base.parent.parent):
            with contextlib.suppress(OSError):
                os.chmod(d, 0o700)
        items: list[dict[str, Any]] = []
        try:
            for path in sorted(found):
                info = found[path]
                item: dict[str, Any] = {"path": path, "mode": stat.S_IMODE(info.st_mode)}
                if path in overwrites:
                    item["overwrite"] = True
                if stat.S_ISLNK(info.st_mode):
                    item["link"] = os.readlink(path)
                elif stat.S_ISREG(info.st_mode):
                    item["file"] = str(len(items))
                    shutil.copy2(path, base / item["file"], follow_symlinks=False)
                    os.chmod(base / item["file"], 0o600)
                items.append(item)
            text = json.dumps({"command": command[:2000], "workspace": workspace, "time": time.time(), "bytes": size, "items": items}, ensure_ascii=False)
            (base / "manifest.json").write_text(text, encoding="utf-8", errors="surrogateescape")
        except BaseException:
            shutil.rmtree(base, ignore_errors=True)
            raise
    except (OSError, ValueError) as exc:
        raise BackupError(f"{type(exc).__name__}: {exc}") from exc
    prune(keep=name)
    return name


def listing() -> list[tuple[str, dict[str, Any]]]:
    """Newest first."""
    out = []
    for item in folder().iterdir() if folder().is_dir() else ():
        try:
            out.append((item.name, json.loads((item / "manifest.json").read_text(encoding="utf-8", errors="surrogateescape"))))
        except (OSError, ValueError):
            continue
    return sorted(out, key=lambda x: x[1]["time"], reverse=True)


def prune(keep: str = "") -> None:
    total = 0
    for name, data in listing():
        total += data["bytes"]
        if name != keep and (total > KEEP_BYTES or data["time"] < time.time() - KEEP_DAYS * 86400):
            shutil.rmtree(folder() / name, ignore_errors=True)


def restore(name: str, overwrite: bool = False) -> tuple[list[str], list[str]]:
    """Put files back. Returns what was restored and what was left alone because something else is there."""
    data = dict(listing()).get(name)
    if data is None:
        raise BackupError(f"no backup named {name}")
    done: list[str] = []
    kept: list[str] = []
    folders = []
    for item in data["items"]:
        path = item["path"]
        source = folder() / name / item["file"] if "file" in item else None
        if source is None and "link" not in item:
            if not os.path.lexists(path):
                os.makedirs(path, exist_ok=True)
                folders.append(item)
            continue
        if os.path.lexists(path):
            same = (
                source is not None
                and os.path.isfile(path)
                and not os.path.islink(path)
                and Path(path).read_bytes() == source.read_bytes()
            ) or (
                source is None
                and os.path.islink(path)
                and os.readlink(path) == item.get("link")
            )
            if same:
                continue
            allow_replace = overwrite or bool(item.get("overwrite"))
            if not allow_replace or (os.path.isdir(path) and not os.path.islink(path)):
                kept.append(path)
                continue
            os.unlink(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if source is None:
            os.symlink(item["link"], path)
        else:
            shutil.copy2(source, path)
            os.chmod(path, item["mode"])
        done.append(path)
    for item in reversed(folders):
        os.chmod(item["path"], item["mode"])
    return done, kept
