"""Programs that start other code: ``uv run x.py``, ``pipx run tool``, ``pytest x.py``, ``python -m unittest x``.

Two questions are answered here, so that no rule has to know a launcher by its full command line:

* ``environment_command``: which command does an environment runner start? It is then checked like any other.
* ``check_launched_code``: which files of the project does a tool execute? They are inspected like ``python3 file``.
"""

from __future__ import annotations

import fnmatch
import os
import re
from typing import TYPE_CHECKING, Any, Iterable

from .parser import UNKNOWN, has_glob, plain
from .paths import in_scope, is_own_temp, is_within_workspace, normalize

if TYPE_CHECKING:
    from .evaluator import Ctx, World

_UV_VALUED = (
    "--extra --no-extra --group --no-group --only-group --with --with-editable --with-requirements --package --index --default-index -i --index-url "
    "--extra-index-url -f --find-links -P --upgrade-package --upgrade-group --resolution --prerelease --fork-strategy --exclude-newer "
    "--exclude-newer-package --index-strategy --keyring-provider -C --config-setting --config-settings --config-settings-package "
    "--no-build-isolation-package --no-build-package --no-binary-package --no-sources-package --reinstall-package --refresh-package --link-mode "
    "--cache-dir -p --python --color --project --config-file --allow-insecure-host --trusted-host --python-platform --python-fetch "
    "--python-preference -w --from -c --constraints -b --build-constraints --overrides --preview-features --env-file"
)
_UV_FLAGS = (
    "--all-extras --no-dev --dev --only-dev --no-default-groups --all-groups --no-editable --inexact --exact --no-env-file --isolated --active --no-sync "
    "--locked --frozen --all-packages --no-project --no-config --no-index -U --upgrade --reinstall --no-build-isolation --compile-bytecode "
    "--no-sources --no-build --no-binary -n --no-cache --refresh --managed-python --no-managed-python --no-python-downloads -q --quiet -v --verbose "
    "--native-tls --system-certs --offline --no-progress --preview --no-preview -s --script --gui-script -m --module"
)
_CONDA = ("run", "-n --name -p --prefix", "-v --verbose --dev --debug-wrapper-scripts --no-capture-output --live-stream -d --detach -s")
# runner -> (subcommand that starts a command, options with a value, options without); None: every use starts one.
_RUNNERS: dict[str, tuple[str | None, frozenset[str], frozenset[str]]] = {
    name: (sub, frozenset(valued.split()), frozenset(flags.split()))
    for name, (sub, valued, flags) in {
        "uv": ("run", _UV_VALUED, _UV_FLAGS),
        "uvx": (None, _UV_VALUED, _UV_FLAGS),
        "pipx": ("run", "--spec --python --pip-args --index-url -i --fetch-missing-python --with", "--no-cache --pypackages --verbose -v --quiet -q --system-site-packages --path"),
        "poetry": ("run", "-P --project", "-q --quiet -v -vv -vvv --verbose -n --no-interaction --no-plugins --no-cache --ansi --no-ansi"),
        "pipenv": ("run", "--python --pypi-mirror", "-q --quiet -v --verbose --system --site-packages"),
        "pdm": ("run", "-p --project -c --config --venv", "-s --site-packages --no-self --recreate -q --quiet -v --verbose -I --ignore-python -n --non-interactive"),
        "hatch": ("run", "-e --env -p --project --data-dir --cache-dir --config", "-v --verbose -q --quiet --color --no-color --interactive --no-interactive"),
        "rye": ("run", "--pyproject", "-l --list"),
        "pixi": ("run", "-e --environment --manifest-path --color --concurrent-downloads --concurrent-solves", "--frozen --locked --as-is --no-install --clean-env -x --executable -v --verbose -q --quiet --no-progress --skip-deps"),
        "conda": _CONDA, "mamba": _CONDA, "micromamba": _CONDA,
    }.items()
}
_DIRECTORY_OPTIONS = {"uv": ("--directory",), "uvx": ("--directory",), "poetry": ("--directory", "-C"), **dict.fromkeys(("conda", "mamba", "micromamba"), ("--cwd",))}
_PY_FILE_RE = re.compile(r"[^:]*\.pyw?", re.I | re.S)
_TOOL_NAME_RE = re.compile(r"([A-Za-z][\w.-]*)(?:\[[^\]]*\])?(?:@[\w.+-]+|[=<>~!].*)?")
_MODULE_RE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")

# What a tool does with the Python files it is given.
_PYTEST = frozenset("pytest py.test ward nosetests".split())
_UNITTEST = frozenset("unittest nose2 trial green".split())
_SCRIPT_TOOLS = frozenset(
    "coverage ipython ipython3 bpython ptpython streamlit kernprof pdb ipdb pudb cProfile profile trace runpy viztracer scalene memray pyinstrument "
    "austin py-spy debugpy accelerate torchrun marimo manim mpremote bokeh panel chainlit".split()
)
_APP_TOOLS = frozenset(
    "uvicorn gunicorn hypercorn daphne granian flask fastapi celery dramatiq rq arq huey_consumer litestar quart sanic nox fab invoke inv locust doit scons doctest".split()
)
_DEFAULT_FILES = {
    "flask": ("app.py", "wsgi.py"), "fastapi": ("main.py", "app.py", "api.py"), "nox": ("noxfile.py",), "fab": ("fabfile.py",), "invoke": ("tasks.py",),
    "inv": ("tasks.py",), "locust": ("locustfile.py",), "doit": ("dodo.py",), "scons": ("SConstruct",),
}
_SOURCE_ONLY = frozenset(
    "ruff black isort flake8 pylint mypy pyright basedpyright ty pyre pytype autopep8 yapf pyflakes bandit semgrep vulture pycodestyle pydocstyle pyupgrade "
    "autoflake radon xenon py_compile compileall tabnanny tokenize ast dis pyclbr symtable json.tool pre-commit code codium cursor subl zed kate gedit open "
    "xdg-open pygmentize cloc tokei scc ctags pip pip3 uv uvx poetry pdm hatch rye pixi pipx pipenv conda mamba micromamba twine build".split()
)
_JS_TEST_TOOLS = frozenset("jest vitest mocha ava".split())
_OTHER_LANGUAGES = frozenset("tsx ts-node ts-node-esm vite-node esno zx nodemon bats".split())
_VALUE_IS_NOT_CODE = frozenset("-k -p -m -s -t -o -c -n -W --pattern --start-directory --top-level-directory --source --omit --include --rcfile --data-file --cov --maxfail --tb".split())
_MAX_SEARCHED = 900_000  # bytes of source that one test search inspects; what is left is reported by name


class Launchers:
    ws: str
    pol: Any
    texts: dict[str, str]
    copies: dict[str, str]
    written: frozenset[str]
    written_files: list[str]
    unverified: list[str]
    testing: bool
    _sub: Any
    _cd_quiet: Any
    path: Any
    own_script: Any
    check_preexisting_script: Any
    _is_session_written: Any
    _has_session_written: Any
    _matching_session_scripts: Any
    _reveals: Any
    check_python_startup_hooks: Any
    check_js_tests: Any

    # -- environment runners

    def environment_command(self, exe: str, args: list[str], w: "World", ctx: "Ctx") -> bool:
        """Check the command that uv, poetry, pipx ... starts. False when this use starts none."""
        sub, valued, flags = _RUNNERS[exe]
        folders = _DIRECTORY_OPTIONS.get(exe, ())
        waiting = [sub] if sub else []
        tool = sub is None or exe == "pipx"
        mode: list[str] = []
        starts: list[int] = []  # where the command may begin
        unsure = False  # the option before this word is unknown: the word is its value or already the command
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                i += 1
                if waiting:
                    continue
                break
            if not tok.startswith("-") or tok == "-":
                if not waiting and not unsure:
                    break
                if not waiting:
                    starts.append(i)
                    unsure = False
                    i += 1
                    continue
                if exe == "uv" and tok == "tool" and args[i + 1 : i + 2] == ["run"]:
                    tool = True
                    i += 1
                elif tok != waiting[0]:
                    return False
                waiting = []
                i += 1
                continue
            name, eq, value = tok.partition("=")
            glued = not tok.startswith("--") and len(tok) > 2 and tok[:2] in valued
            if not eq and not glued:
                value = args[i + 1] if i + 1 < len(args) else ""
            i += 1
            if name in folders:
                (w, *_), _ = self._cd_quiet(value, w)
                i += not eq
            elif name in valued:
                if name == "--env-file":
                    self.path(w, value, "read", exe)
                i += not eq
            elif exe in ("uv", "uvx") and (name in ("--script", "--gui-script", "--module") or re.fullmatch(r"-[a-zA-Z]*[sm]", tok)):
                mode = ["-m"] if name == "--module" or tok[-1] == "m" and not tok.startswith("--") else ["script"]
            elif not (eq or glued or tok in flags) and not waiting:
                unsure = True
                continue
            unsure = False
        if waiting:
            return False
        starts.append(i)
        for at in dict.fromkeys(k for k in starts if k < len(args) and not args[k].startswith("-") or args[k : k + 1] == ["-"]):
            self._sub(self._started(exe, args[at:], mode, tool, w), w, ctx)
        return True

    def _started(self, exe: str, rest: list[str], mode: list[str], tool: bool, w: "World") -> list[str]:
        head = rest[0]
        if mode == ["-m"]:
            return ["python3", "-m", *rest]
        folder = exe == "uv" and w.cwd and UNKNOWN not in head and os.path.isfile(os.path.join(w.cwd, plain(head), "__main__.py"))
        if mode or head == "-" or folder or (_PY_FILE_RE.fullmatch(head) and "://" not in head):
            return ["python3", *rest]
        if exe == "hatch" and re.match(r"[\w.+-]+:.", head):
            return [head.split(":", 1)[1], *rest[1:]]
        named = _TOOL_NAME_RE.fullmatch(head) if tool else None
        return [named.group(1), *rest[1:]] if named else rest

    # -- tools that execute project files

    def check_launched_code(self, tool: str, args: list[str], w: "World", ctx: "Ctx") -> None:
        """Inspect the project files that a tool runs; ``python -m tool`` and ``tool`` are the same here."""
        if not self._has_session_written() or tool in _SOURCE_ONLY or not w.cwd:
            return
        words = [a for a in args if UNKNOWN not in a]
        if words[:1] in (["--version"], ["--help"], ["-h"]):
            return
        if tool in _JS_TEST_TOOLS:
            self.check_js_tests(tool, words, w, ctx)
        elif tool in _OTHER_LANGUAGES:
            for a in words:
                if not a.startswith("-"):
                    self.own_script(w, a, [], ctx, tool)
        elif tool in _PYTEST or tool in _UNITTEST:
            self.check_python_startup_hooks(w, ctx)
            before, self.testing = self.testing, True
            try:
                self._run_tests(tool, words, w, ctx)
            finally:
                self.testing = before
        elif tool in _SCRIPT_TOOLS:
            self.check_python_startup_hooks(w, ctx)
            self._run_first_script(words, w, ctx)
        elif tool in _APP_TOOLS:
            self.check_python_startup_hooks(w, ctx)
            self._run_app(tool, words, w, ctx)
        else:
            for a in words:
                name = a.split("=", 1)[-1] if a.startswith("-") else a
                for real in self._python_files(name, w):
                    if self._is_session_written(real) and self._reveals(w, real, ctx):
                        self.unverified.append(real)  # it is not known whether this program runs the file

    def run_python_file(self, real: str, args: list[str], w: "World", ctx: "Ctx") -> None:
        if self._is_session_written(real):
            self.own_script(w, real, args, ctx, "python")
        else:
            self.check_preexisting_script(w, real, args, ctx, "python")

    def run_python_module(self, module: str, args: list[str], w: "World", ctx: "Ctx") -> bool:
        """Inspect the project files that importing or running this module executes."""
        if not w.cwd or UNKNOWN in module or not _MODULE_RE.fullmatch(module):
            return False
        for root in self._module_roots(w, ctx):
            parts = module.split(".")
            base = os.path.join(root, *parts)
            own = [f for f in (base + ".py",) if self._exists(f)] or [f for f in (base + "/__init__.py", base + "/__main__.py") if self._exists(f)]
            if own:
                for k in range(1, len(parts)):
                    parent = os.path.join(root, *parts[:k], "__init__.py")
                    if self._exists(parent):
                        self.run_python_file(self._real(parent), [], w, ctx)
                for f in own:
                    self.run_python_file(self._real(f), args, w, ctx)
                return True
        return False

    def _run_tests(self, tool: str, words: list[str], w: "World", ctx: "Ctx") -> None:
        folders: list[str] = []
        patterns = ["test*.py", "*_test.py", "conftest.py"] if tool in _PYTEST else ["test*.py"]
        named = False
        before = ""
        for a in words:
            option, eq, value = a.partition("=")
            if a.startswith("--doctest-modules"):
                patterns.append("*.py")
            if (before if not a.startswith("-") else option if eq else "") in ("-p", "--pattern") and tool in _UNITTEST:
                patterns = [value if a.startswith("-") else a]
            elif before in ("-s", "--start-directory", "-t", "--top-level-directory") and tool in _UNITTEST and before[:2] != "-t" and before != "--top-level-directory":
                folders.append(self._real(os.path.join(w.cwd or "/", plain(a))))
            elif option == "--start-directory" and eq:
                folders.append(self._real(os.path.join(w.cwd or "/", plain(value))))
            elif not a.startswith("-") and a != "discover" and before not in _VALUE_IS_NOT_CODE:
                files = self._python_files(a.split("::", 1)[0], w)
                full = self._real(os.path.join(w.cwd or "/", plain(a)))
                if files:
                    named = True
                    for real in files:
                        self.run_python_file(real, [], w, ctx)
                elif not has_glob(a) and os.path.isdir(full):
                    folders.append(full)
                elif tool in _UNITTEST or "/" in a or ".py" in a:
                    named = True  # a test that does not exist is an error, not a search
                if tool in _UNITTEST and not files and not folders:
                    parts = a.split(".")
                    any(self.run_python_module(".".join(parts[:n]), [], w, ctx) for n in range(len(parts), 0, -1))
            before = a if a.startswith("-") else ""
        written = self._session_python()
        if tool in _PYTEST:
            for real in written:
                if os.path.basename(real) == "conftest.py":
                    self.run_python_file(real, [], w, ctx)
        if named and not folders:
            return
        folders = folders or [self._real(w.cwd or "/")]
        inside = [f for f in written if any(is_within_workspace(f, d) for d in folders)]
        tests = [f for f in inside if any(fnmatch.fnmatch(os.path.basename(f), p) for p in patterns)]
        # Older tests may import the rest. Reading them all takes too long, so a file that would be refused is reported.
        rest = [f for f in written if f not in tests and is_within_workspace(f, self._real(w.cwd or "/"))]
        left = _MAX_SEARCHED
        for real in tests + rest:
            left -= os.path.getsize(real) if os.path.isfile(real) else 0
            if left < 0:
                self.unverified.append(real)
            elif real in tests:
                self.run_python_file(real, [], w, ctx)
            elif self._reveals(w, real, ctx):
                self.unverified.append(real)

    def _run_first_script(self, words: list[str], w: "World", ctx: "Ctx") -> None:
        for k, a in enumerate(words):
            if a in ("-m", "--module") and k + 1 < len(words):
                if not self.run_python_module(words[k + 1], words[k + 2 :], w, ctx):
                    self.check_launched_code(words[k + 1], words[k + 2 :], w, ctx)
                return
            if a.startswith("-") or (k and words[k - 1] in _VALUE_IS_NOT_CODE):
                continue
            files = self._python_files(a, w, any_name=True)
            for real in files:
                self.run_python_file(real, words[k + 1 :], w, ctx)
            if files:
                return

    def _run_app(self, tool: str, words: list[str], w: "World", ctx: "Ctx") -> None:
        found = False
        for k, a in enumerate(words):
            option, eq, value = a.partition("=")
            if a.startswith("-") and not eq:
                continue
            name = value if a.startswith("-") else a
            named = ":" in name or "." in name or (option if eq else words[k - 1] if k else "") in ("--app", "-A", "-m", "--module", "--app-dir")
            files = self._python_files(name.split(":", 1)[0], w)
            for real in files:
                self.run_python_file(real, [], w, ctx)
            found |= bool(files) or (named and self.run_python_module(name.split(":", 1)[0], [], w, ctx))
        for name in () if found else _DEFAULT_FILES.get(tool, ()):
            if self._exists(os.path.join(w.cwd or "/", name)):
                self.run_python_file(self._real(os.path.join(w.cwd or "/", name)), [], w, ctx)

    # -- finding files

    def _real(self, path: str) -> str:
        return normalize(os.path.realpath(path))

    def _exists(self, path: str) -> bool:
        if os.path.lexists(path):
            return True
        real = self._real(path)
        return real in self.texts or real in self.copies or real in self.written_files

    def _module_roots(self, w: "World", ctx: "Ctx") -> Iterable[str]:
        cwd = w.cwd or "/"
        extra = dict(ctx.env).get("PYTHONPATH") or w.get("PYTHONPATH") or ""
        roots = [cwd, *(os.path.join(cwd, plain(p)) for p in extra.split(":") if p and UNKNOWN not in p), os.path.join(cwd, "src")]
        return dict.fromkeys(normalize(r) for r in roots)

    def _python_files(self, name: str, w: "World", any_name: bool = False) -> list[str]:
        """The Python files a word names (with ``any_name`` also a session-written file without .py)."""
        if has_glob(name):
            return [real for real, _ in self._matching_session_scripts(w, name) if real.endswith((".py", ".pyw"))]
        full = os.path.join(w.cwd or "/", plain(name))
        if not name or "\0" in name or len(name) > 1000 or not self._exists(full) or os.path.isdir(full):
            return []
        real = self._real(full)
        return [real] if _PY_FILE_RE.fullmatch(name) or (any_name and self._is_session_written(real)) else []

    def _session_python(self) -> list[str]:
        found = {f for f in (*self.written, *self.texts, *self.copies, *self.written_files) if f.endswith(".py")}
        return sorted(f for f in found if in_scope(f, self.ws, self.pol) and not is_own_temp(f, self.ws, self.pol) and self._exists(f))
