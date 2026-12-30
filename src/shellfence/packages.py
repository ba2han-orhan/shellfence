"""Project code that npm, pnpm, yarn, bun, ``node --run`` and ``deno task`` start.

The commands are written in ``package.json`` (or ``deno.json``), and an install runs some of them without naming
them. A few configuration files name code as well. All of it is inspected like a command of the session.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from typing import TYPE_CHECKING, Any

from .parser import UNKNOWN, plain
from .paths import in_scope, normalize

if TYPE_CHECKING:
    from .evaluator import Ctx, World

_DIR_OPTIONS = ("--prefix", "-C", "--cwd", "--dir")
_VALUED = frozenset(
    "--loglevel --log-level --registry --config --cache --filter -F --workspace -w --script-shell --reporter --color "
    "--userconfig --globalconfig --node-options --tag --omit --include --otp --access --store-dir --modules-folder --cache-folder".split()
)
_WIDE_RE = re.compile(r"(?:-w|-ws|-r|-F|--recursive|--workspaces?|--filter)(?:=.*)?", re.S)

# A script name stands for itself and its pre/post hooks.
_INSTALL = ("install", "prepare", "prepublish", "dependencies", "pnpm:devPreinstall")
_TEST, _START, _STOP = ("test",), ("start",), ("stop",)
_RUN = frozenset(("run", "run-script", "rum", "urn"))
_STARTED: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(
        "install i in ins inst insta instal isnt isnta isntal isntall add a ci clean-install ic install-clean isntall-clean rebuild rb link ln "
        "update up upgrade udpate upgrade-interactive remove rm r un uninstall unlink prune dedupe ddp audit fetch deploy import".split(),
        _INSTALL,
    ),
    **dict.fromkeys("install-test it install-ci-test cit clean-install-test sit".split(), _INSTALL + _TEST),
    "pack": ("pack", "prepare", "prepublishOnly"),
    "publish": ("publish", "pack", "prepare", "prepublish", "prepublishOnly"),
    "version": ("version",),
    "test": _TEST, "t": _TEST, "tst": _TEST, "start": _START, "stop": _STOP,
    "restart": ("restart", *_STOP, *_START),
}
_NPM_OTHER = frozenset(
    "exec x init create innit info view show v list ls ll la outdated cache config c get set login logout adduser whoami search s find help why explain "
    "fund doctor bin root prefix docs home repo bugs issues ping owner team token access dist-tag deprecate undeprecate star stars unstar profile org "
    "edit explore completion query sbom pkg diff hook shrinkwrap help-search trust stage".split()
)
_MAX_PACKAGE_COMMANDS = 300  # for one check; a package that is left is reported by name
_MAX_TEST_SOURCE = 600_000  # bytes of test files that one search inspects
_MAX_GYP_COMMANDS = 200
_PACKAGE_FILES = ("package.json", "package.json5", "package.yaml")
_TASK_FILES = ("deno.json", "deno.jsonc")
_CONFIG_FILES = frozenset((".pnpmfile.cjs", ".pnpmfile.mjs", ".yarnrc", ".yarnrc.yml", ".npmrc", "binding.gyp", "bunfig.toml"))
_JS_EXT = r"\.[cm]?[jt]sx?"
_JS_TEST_RE = re.compile(rf"(?:.*[._-])?(?:test|spec)(?:[._-].*)?{_JS_EXT}|(?:vitest|vite|jest|ava)\.(?:config|setup).*{_JS_EXT}|\.mocharc\.[cm]?js", re.S)
_JS_TEST_FOLDER_RE = re.compile(rf"(?:^|/)(?:tests?|__tests__)/(?:.*/)?[^/]+{_JS_EXT}$", re.S)


class Packages:
    ws: str
    pol: Any
    texts: dict[str, str]
    copies: dict[str, str]
    written: frozenset[str]
    written_files: list[str]
    unknown_writes: set[str]
    reading: list[str]
    unverified: list[str]
    inspected_scripts: list[str]
    inspected_paths: list[str]
    testing: bool
    shared: Any
    own_script: Any
    record_produced: Any
    _is_session_written: Any
    _has_session_written: Any
    _read_script_versions: Any
    _shell_script: Any
    _situation: Any

    def check_package_json(self, exe: str, w: "World", args: list[str], ctx: "Ctx") -> None:
        """Inspect every project command that this package manager call starts."""
        if not self._has_session_written() and "pkg" not in args:
            return
        workdir, pos, wide, ignore = self._package_arguments(w, args, ctx)
        if exe in ("npm", "pnpm") and pos[:1] == ["pkg"]:
            self._edit_package(workdir, pos[1:])
            return
        if pos[:1] == ["workspace"]:
            pos, wide = pos[2:], True
        elif pos[:1] in (["workspaces"], ["recursive"], ["multi"], ["m"]):
            pos, wide = [p for p in pos[1:] if p != "foreach"], True
        names, install = self._started_scripts(exe, pos)
        if ignore and install:
            names = set()
        for real in self._session_files(_CONFIG_FILES):
            self._package_config(exe, real, install and not ignore, w, ctx)
        if names is not None and not names:
            return
        files = [f for name in ((*_TASK_FILES, *_PACKAGE_FILES) if exe == "deno" else _PACKAGE_FILES) for f in self._nearest(workdir, name)]
        if wide or install or workdir is None:
            files += self._session_files(frozenset(_PACKAGE_FILES))
        for real in dict.fromkeys(files):
            self._run_package_scripts(exe, real, names, w, ctx)

    def _package_arguments(self, w: "World", args: list[str], ctx: "Ctx") -> tuple[str | None, list[str], bool, bool]:
        """The folder, the plain words, whether more than one package is meant, and whether hooks are switched off."""
        workdir = w.cwd
        pos: list[str] = []
        wide = False
        i = 0
        while i < len(args):
            tok = args[i]
            i += 1
            if tok == "--":
                pos += args[i:]
                break
            if not tok.startswith("-"):
                pos.append(tok)
                continue
            wide |= bool(_WIDE_RE.fullmatch(tok))
            name, eq, value = tok.partition("=")
            if tok.startswith("-C") and len(tok) > 2:
                name, eq, value = "-C", "=", tok[2:].removeprefix("=")
            if name not in _VALUED and name not in _DIR_OPTIONS:
                continue
            if not eq:
                value = args[i] if i < len(args) else ""
                i += 1
            if name in _DIR_OPTIONS:
                workdir = normalize(os.path.realpath(os.path.join(workdir, plain(value)))) if workdir and UNKNOWN not in value else None
            elif name == "--script-shell":
                self.own_script(w, value, [], ctx)
            elif name == "--node-options":
                self._node_options(value, w, ctx)
        about = [k for k, a in enumerate(args) if "ignore-scripts" in a]
        ignore = len(about) == 1 and args[about[0]] in ("--ignore-scripts", "--ignore-scripts=true") and args[about[0] + 1 : about[0] + 2] != ["false"]
        return workdir, pos, wide, ignore

    def _started_scripts(self, exe: str, pos: list[str]) -> tuple[set[str] | None, bool]:
        """The script names that run (None: any of them), and whether this call installs or packs."""
        if exe in ("node", "deno"):
            return (None if not pos or UNKNOWN in pos[0] or "*" in pos[0] else {plain(pos[0])}), False
        if not pos:
            return (set(_INSTALL), True) if exe == "yarn" else (set(), False)
        names: set[str] = set()
        for k, raw in enumerate(pos[:4]):
            if UNKNOWN in raw:
                return None, True
            word = plain(raw)
            if word in _RUN:
                target = pos[k + 1] if k + 1 < len(pos) else ""
                if UNKNOWN in target or target.startswith("/") or "*" in target:
                    return None, False
                return names | {plain(target)}, False
            started = _STARTED.get(word)
            if started is None and exe == "npm" and word not in _NPM_OTHER and len(word) > 1:  # npm accepts any clear abbreviation
                started = tuple(n for command, scripts in _STARTED.items() if command.startswith(word) for n in scripts) or None
            if exe != "npm":
                names.add(word)
            if started is not None:
                return names | set(started), started not in (_TEST, _START, _STOP, _STARTED["restart"])
            if exe == "npm" and word in _NPM_OTHER:
                break
        return names, False

    def _nearest(self, folder: str | None, name: str) -> list[str]:
        while folder:
            real = normalize(os.path.realpath(os.path.join(folder, name)))
            if os.path.lexists(real) or real in self.texts or real in self.written_files:
                return [real]
            if folder in (self.ws, os.path.dirname(folder)):
                break
            folder = os.path.dirname(folder)
        return []

    def _session_files(self, names: frozenset[str] | None = None) -> list[str]:
        found = {f for f in (*self.written, *self.texts, *self.copies, *self.written_files) if f and (names is None or os.path.basename(f) in names)}
        return sorted(f for f in found if self._is_session_written(f))

    def _in_folder(self, real: str, w: "World") -> "World":
        folder = os.path.dirname(real)
        return type(w)(folder, folder, w.old, w.stack, w.vars, w.exported)

    def _run_package_scripts(self, exe: str, real: str, names: set[str] | None, w: "World", ctx: "Ctx") -> None:
        in_session = self._is_session_written(real)
        if not in_session and not in_scope(real, self.ws, self.pol):
            return
        if in_session:
            self.inspected_scripts.append(real)
            self.inspected_paths.append(real)
        versions = None if in_session and real in self.unknown_writes else self._read_script_versions(real, in_tmp=False)
        if not versions or len(self.reading) > 3:
            if in_session:
                self.unverified.append(real)
            return
        inside = self._in_folder(real, w)
        for text in dict.fromkeys(versions):
            try:
                data = json.loads(text)
            except (ValueError, RecursionError):
                if in_session:
                    self.unverified.append(real)
                continue
            scripts = data.get("tasks" if os.path.basename(real) in _TASK_FILES else "scripts") if isinstance(data, dict) else None
            scripts = scripts if isinstance(scripts, dict) else {}
            if exe not in ("node", "deno") and names and "start" in names and "start" not in scripts:
                self.own_script(inside, "server.js", [], ctx, "node")  # what npm starts when nothing is named
            for command in self._script_commands(exe, scripts, names):
                key = ("package", real, command, len(self.reading), self._situation(inside, ctx))
                if key in self.shared.done:
                    continue
                self.shared.done[key] = True
                self.shared.package_commands += 1
                if self.shared.package_commands > _MAX_PACKAGE_COMMANDS:
                    if in_session:
                        self.unverified.append(real)
                    return
                ok = self._shell_script(inside, real, command, [], ctx, in_session=in_session, only_session_callees=not in_session)
                if in_session and not ok:
                    self.unverified.append(real)

    def _script_commands(self, exe: str, scripts: dict[str, Any], names: set[str] | None) -> list[str]:
        hooks = ("",) if exe in ("node", "deno") else ("pre", "", "post")
        queue = list(scripts) if names is None else [h + n for n in sorted(names) for h in hooks]
        found: list[str] = []
        seen: set[str] = set()
        for name in queue:  # grows: a deno task can depend on others
            if name in seen:
                continue
            seen.add(name)
            entry = scripts.get(name)
            if isinstance(entry, dict):
                needs = entry.get("dependencies")
                queue += [n for n in needs if isinstance(n, str)] if isinstance(needs, list) else []
                entry = entry.get("command")
            if isinstance(entry, str) and entry.strip():
                found.append(entry)
        return found

    def _edit_package(self, workdir: str | None, words: list[str]) -> None:
        """``npm pkg set scripts.x=...`` writes a command that a later call runs."""
        if words[:1] not in (["set"], ["delete"], ["fix"]):
            return
        for real in self._nearest(workdir, "package.json"):
            versions = self._read_script_versions(real, in_tmp=False)
            try:
                data = json.loads(versions[0]) if versions and real not in self.unknown_writes else None
            except (ValueError, RecursionError):
                data = None
            pairs = [plain(a).partition("=") for a in words[1:] if words[0] == "set"]
            named = [re.fullmatch(r"scripts(?:\.([^.\[\]]+)|\[([^\[\]]+)\])", key) for key, _, _ in pairs]
            understood = isinstance(data, dict) and not any(UNKNOWN in a for a in words) and all(m or not key.startswith("scripts") for m, (key, _, _) in zip(named, pairs))
            if understood and isinstance(data, dict):
                scripts = data.get("scripts")
                data["scripts"] = scripts = dict(scripts) if isinstance(scripts, dict) else {}
                for m, (_, _, value) in zip(named, pairs):
                    if m:
                        scripts[m.group(1) or m.group(2).strip("'\"")] = value
                self.record_produced(real, known_text=True)
                self.texts[real] = json.dumps(data)
            else:
                self.record_produced(real)

    def _node_options(self, value: str, w: "World", ctx: "Ctx") -> None:
        try:
            words = shlex.split(value.replace("=", " "))
        except ValueError:
            words = value.replace("=", " ").split()
        for flag, target in zip(words, words[1:]):
            if flag in ("-r", "--require", "--import", "--loader", "--experimental-loader"):
                self.own_script(w, target, [], ctx, "node")

    def _package_config(self, exe: str, real: str, install: bool, w: "World", ctx: "Ctx") -> None:
        """Configuration files that name code which the package manager itself runs."""
        name = os.path.basename(real)
        inside = self._in_folder(real, w)
        if name.startswith(".pnpmfile"):
            if exe == "pnpm":
                self.own_script(inside, real, [], ctx, "node")
            return
        if not (
            exe in ("npm", "pnpm") and name == ".npmrc"
            or exe == "yarn" and name.startswith(".yarnrc")
            or exe == "bun" and name == "bunfig.toml"
            or install and name == "binding.gyp"
        ):
            return
        versions = None if real in self.unknown_writes else self._read_script_versions(real, in_tmp=False)
        if not versions:
            self.unverified.append(real)
        for text in dict.fromkeys(versions or ()):
            if name == "binding.gyp":
                commands = list(dict.fromkeys(_gyp_commands(text)))
                if len(commands) > _MAX_GYP_COMMANDS:
                    self.unverified.append(real)
                for command in commands[:_MAX_GYP_COMMANDS]:
                    if not self._shell_script(inside, real, command, [], ctx, in_session=True):
                        self.unverified.append(real)
                continue
            if name == "bunfig.toml":
                for block in re.findall(r"(?m)^[ \t]*preload[ \t]*=([^\]\n]*(?:\n[^\]=]*)?)", text):
                    for target in re.findall(r"[\"']([^\"'\n]+)[\"']", block):
                        self.own_script(inside, target, [], ctx, "bun")
                continue
            for line in text.splitlines():
                m = re.match(r"[\s-]*([\w-]+)[ \t]*[:= \t][ \t]*(\S.*)$", line)
                if not m:
                    continue
                key, value = m.group(1), m.group(2).strip().strip("'\"")
                if key == "node-options":
                    self._node_options(value, inside, ctx)
                elif key == "script-shell":
                    self.own_script(inside, value, [], ctx)
                elif key in ("yarnPath", "yarn-path", "path"):
                    self.own_script(inside, value, [], ctx, "node")

    def check_js_tests(self, exe: str, words: list[str], w: "World", ctx: "Ctx") -> None:
        """A JavaScript test runner executes the named files, or every test file it finds."""
        if not self._has_session_written() or not w.cwd:
            return
        before, self.testing = self.testing, True
        try:
            named = False
            for a in words:
                if not a.startswith("-") and UNKNOWN not in a:
                    full = normalize(os.path.realpath(os.path.join(w.cwd, plain(a))))
                    named |= os.path.isfile(full) or full in self.texts
                    self.own_script(w, a, [], ctx, exe)
            left = _MAX_TEST_SOURCE
            for real in () if named else self._session_files():
                if _JS_TEST_RE.fullmatch(os.path.basename(real)) or _JS_TEST_FOLDER_RE.search(os.path.relpath(real, self.ws)):
                    left -= os.path.getsize(real) if os.path.isfile(real) else 0
                    if left < 0:
                        self.unverified.append(real)
                    else:
                        self.own_script(w, real, [], ctx, exe)
        finally:
            self.testing = before


def _gyp_commands(text: str) -> list[str]:
    """The commands in ``<!(...)`` and ``<!@(...)`` of a binding.gyp."""
    found: list[str] = []
    end = 0
    for m in re.finditer(r"<!@?\(", text):
        if m.start() < end:
            continue
        depth = 1
        end = m.end()
        while end < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[end], 0)
            end += 1
        found.append(text[m.end() : end - (not depth)])
    return found
