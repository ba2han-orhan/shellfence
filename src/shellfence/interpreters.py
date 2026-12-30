"""Checks for code passed inline to Python, Node, Perl, awk, sed and similar tools.

Known-dangerous primitives are denied. Everything that is not provably harmless asks: a list of bad
words alone is easy to dodge (``getattr(os, 'sys' + 'tem')``).
"""

from __future__ import annotations

import ast
import base64
import os
import re
import sys
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Callable, Sequence

DANGER_RE = re.compile(
    r"\b(?:urllib|requests|httpx|aiohttp|http\.client|socket|subprocess|pty|ctypes|runpy|shutil\.rmtree"
    r"|os\.(?:remove|unlink|rmdir|removedirs|system|popen|environ|exec\w*|spawn\w*|posix_spawn\w*|fork|rename|replace))\b"
    r"|\b(?:child_process|execSync|spawnSync|execFile\w*|fs\.(?:rm|unlink|readFile|writeFile)\w*|net\.connect|Deno\.\w+)\b"
    r"|\b(?:b64decode|base64\.decode|fromCharCode|__import__|passthru|shell_exec|proc_open|create_subprocess\w*|os\.execute|rm_rf)\b"
    r"|\b(?:fetch|eval|exec|system|popen|open|unlink)\s*\("
    r"|/etc/(?:passwd|shadow|sudoers)|\.ssh\b|\.aws\b|\.env\b|id_rsa|id_ed25519|auth\.json|credentials\.json",
    re.I,
)

# Denied even in the default mode: hidden code, raw sockets, wiping trees, and credential files.
ALWAYS_BAD_RE = re.compile(
    r"\b(?:b64decode|__import__|rmtree|socket|pty|ctypes|os\.environ)\b|\b(?:eval|exec)\s*\("
    r"|/etc/(?:passwd|shadow|sudoers)|\.ssh\b|\.aws\b|\.env\b(?!\.example)|id_rsa|id_ed25519|auth\.json|credentials\.json"
)

_SAFE_MODULES = frozenset(
    "json sys math re datetime time random string statistics decimal fractions itertools functools collections "
    "textwrap calendar uuid hashlib zlib binascii struct operator bisect heapq unicodedata colorsys platform html csv ast difflib".split()
)
_SAFE_SYS = frozenset("version version_info platform executable argv stdin stdout stderr maxsize exit byteorder path prefix".split())
_UNSAFE_NAMES = frozenset(
    "open exec eval compile getattr setattr delattr vars globals locals breakpoint input help memoryview super".split()
)
# Reaching another module through an attribute (json.codecs.open), frame/code introspection, or
# dynamic attribute/format/file helpers must not look harmless.
_MODULE_ATTRS = frozenset(sys.stdlib_module_names) - {"datetime", "time", "random", "string", "copy", "statistics"} | {
    "open", "modules", "system", "popen", "environ",
    "gi_frame", "cr_frame", "ag_frame", "tb_frame", "f_builtins", "f_globals", "f_locals", "f_back", "f_code",
    "gi_code", "cr_code", "ag_code", "co_consts", "tb_next", "gi_yieldfrom", "cr_await", "ag_await",
    "attrgetter", "methodcaller", "Formatter", "vformat", "get_field", "get_value",
    "main", "libc_ver", "freedesktop_os_release", "file_digest", "remote_exec", "parser",
}


def python_is_harmless(code: str) -> bool:
    """True when the code only computes and prints, using a short list of modules."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return _tree_is_harmless(tree)


def _tree_is_harmless(tree: ast.AST) -> bool:
    nodes = list(ast.walk(tree))
    safe_sys_ids = {
        id(n.value)
        for n in nodes
        if isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == "sys"
        and n.attr in _SAFE_SYS
        and isinstance(n.ctx, ast.Load)
    }
    for node in nodes:
        if isinstance(node, ast.ClassDef):
            return False
        if isinstance(node, ast.Import):
            if any(a.name not in _SAFE_MODULES for a in node.names):
                return False
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in _SAFE_MODULES or node.module == "sys":
                return False
            if any(a.name in _MODULE_ATTRS or a.name.startswith("_") or a.name == "*" for a in node.names):
                return False
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_") or node.attr in _MODULE_ATTRS:
                return False
            if isinstance(node.value, ast.Name) and node.value.id == "sys" and node.attr not in _SAFE_SYS:
                return False
            if node.attr in ("format", "format_map"):
                if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
                    return False
                if re.search(r"\{[^}]*[.\[]", node.value.value):
                    return False
        elif isinstance(node, ast.Name):
            if node.id in _UNSAFE_NAMES or node.id.startswith("__"):
                return False
            if node.id == "sys" and isinstance(node.ctx, ast.Load) and id(node) not in safe_sys_ids:
                return False
        elif isinstance(node, ast.alias) and node.name == "sys" and node.asname:
            return False
    return True


_PATH_WRITES = frozenset("write_text write_bytes touch mkdir".split())
_PATH_READS = frozenset("read_text read_bytes".split())
_PATH_STAT_ONLY = frozenset(
    "exists is_file is_dir is_symlink is_fifo is_socket is_block_device is_char_device is_mount is_junction stat lstat".split()
)
_OS_PATH_STAT = frozenset(
    "exists lexists isfile isdir islink ismount isjunction getsize getmtime getatime getctime".split()
)
_OS_STAT = frozenset("stat lstat".split())
# Path methods that reach a file the program did not name.
_PATH_MOVES = frozenset(
    "parent parents joinpath with_name with_suffix with_stem with_segments glob rglob iterdir walk home cwd resolve absolute expanduser "
    "readlink symlink_to hardlink_to link_to rename unlink rmdir chmod lchmod relative_to open owner group samefile anchor drive root copy "
    "copy_into move move_into from_uri buffer opener parser".split()
)


@lru_cache(maxsize=256)
def python_nodes(code: str) -> tuple[ast.AST, ...]:
    """Every node of Python source. Shared between checks, so callers must not change the nodes."""
    return tuple(ast.walk(ast.parse(code)))


_FILE_MODULES = frozenset(("os", "os.path", "pathlib"))


def python_file_use(code: str, argv: list[str], allowed_modules: frozenset[str] = frozenset()) -> list[tuple[str, str]] | None:
    """Files that harmless code opens (see _python_file_use); the same question is answered once."""
    try:
        for level, module, _names in imported_module_specs(code):
            if not level and module not in _FILE_MODULES and module not in _SAFE_MODULES and module.split(".")[0] not in allowed_modules:
                return None  # the last step would refuse this import whatever the arguments are
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    used = _python_file_use(code, tuple(argv) if "argv" in code or not code.isascii() else (), allowed_modules)
    return None if used is None else list(used)


@lru_cache(maxsize=256)
def _python_file_use(code: str, argv: tuple[str, ...], allowed_modules: frozenset[str]) -> list[tuple[str, str]] | None:
    """Files that harmless code opens, as (path, "read" or "write"); None when that is not certain.

    Every path must be a string in the code or an argument of the program.
    """
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    nodes = list(ast.walk(tree))
    bound: dict[str, int] = {}
    for n in nodes:
        names: list[str | None] = []
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            names = [n.id]
        elif isinstance(n, ast.arg):
            names = [n.arg]
        elif isinstance(n, ast.alias):
            names = [n.asname or n.name]
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
            names = [n.name]
        elif isinstance(n, (ast.MatchAs, ast.MatchStar, ast.MatchMapping)):
            return None
        for name in names:
            if name:
                bound[name] = bound.get(name, 0) + 1
    if "open" in bound or any(isinstance(n, ast.ClassDef) for n in nodes):
        return None

    values: dict[str, set[str]] = {}

    def is_argv(n: ast.AST) -> bool:
        return isinstance(n, ast.Attribute) and n.attr == "argv" and isinstance(n.value, ast.Name) and n.value.id == "sys"

    def text_of(n: ast.AST) -> set[str] | None:
        """All strings this expression can be, or None."""
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return {n.value}
        if isinstance(n, ast.Name):
            return values.get(n.id)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "Path" and len(n.args) == 1:
            return text_of(n.args[0])
        if isinstance(n, ast.Subscript) and is_argv(n.value) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, int):
            if 1 <= n.slice.value <= len(argv):
                return {argv[n.slice.value - 1]}
            return None
        parts: list[set[str] | None] = []
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            parts = [text_of(n.left), text_of(n.right)]
        elif isinstance(n, ast.JoinedStr):
            for v in n.values:
                if isinstance(v, ast.FormattedValue):
                    parts.append(text_of(v.value) if v.conversion == -1 and v.format_spec is None else None)
                else:
                    parts.append(text_of(v))
        if not parts or any(p is None for p in parts):
            return None
        out = {""}
        for p in parts:
            out = {a + b for a in out for b in p or ()}
            if len(out) > 50:
                return None
        return out

    # Every place that binds a name, with the strings it can get there (None: not known yet).
    calls: dict[str, list[ast.Call]] = {}
    call_names = set()
    for n in nodes:
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
            calls.setdefault(n.func.id, []).append(n)
            call_names.add(id(n.func))
    escaped = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and id(n) not in call_names}
    sources: list[tuple[str, list[ast.expr] | str]] = []  # name and the expressions, or one fixed string
    for n in nodes:
        if isinstance(n, ast.For) and isinstance(n.target, ast.Name) and isinstance(n.iter, (ast.Tuple, ast.List)):
            sources.append((n.target.id, list(n.iter.elts)))
        elif isinstance(n, ast.FunctionDef) and n.name not in escaped and bound.get(n.name) == 1 and not n.decorator_list:
            a = n.args
            simple = not (a.vararg or a.kwarg or a.kwonlyargs or a.posonlyargs or a.defaults)
            uses = calls.get(n.name, [])
            if simple and uses and all(len(c.args) == len(a.args) and not c.keywords and not any(isinstance(x, ast.Starred) for x in c.args) for c in uses):
                sources += [(p.arg, [c.args[k] for c in uses]) for k, p in enumerate(a.args)]
        elif isinstance(n, ast.Assign) and len(n.targets) == 1:
            target, value = n.targets[0], n.value
            if isinstance(target, ast.Name):
                sources.append((target.id, [value]))
            elif isinstance(target, ast.Tuple) and all(isinstance(e, ast.Name) for e in target.elts):
                names_ = [e.id for e in target.elts if isinstance(e, ast.Name)]
                if isinstance(value, ast.Tuple) and len(value.elts) == len(names_) and not any(isinstance(e, ast.Starred) for e in value.elts):
                    sources += [(x, [v]) for x, v in zip(names_, value.elts)]
                elif isinstance(value, ast.Subscript) and is_argv(value.value) and isinstance(value.slice, ast.Slice):
                    s = value.slice
                    if isinstance(s.lower, ast.Constant) and s.lower.value == 1 and s.upper is None and s.step is None and len(argv) == len(names_):
                        sources += list(zip(names_, argv))
    by_name: dict[str, list[list[ast.expr] | str]] = {}
    for name, src in sources:
        by_name.setdefault(name, []).append(src)
    dependents: dict[str, list[str]] = {}
    ready: list[str] = []
    for name, all_src in by_name.items():
        if bound.get(name) != len(all_src):
            continue
        deps: set[str] = set()
        for src in all_src:
            if not isinstance(src, str):
                for e in src:
                    for sub in ast.walk(e):
                        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id in by_name:
                            deps.add(sub.id)
        for dep in deps:
            dependents.setdefault(dep, []).append(name)
        if not deps:
            ready.append(name)
    for name in ready:
        # A name is known only when every binding of it is; one that refers to itself never is.
        if name in values:
            continue
        all_src = by_name[name]
        result: set[str] | None = set()
        for src in all_src:
            for piece in [{src}] if isinstance(src, str) else [text_of(e) for e in src]:
                result = None if piece is None or result is None else result | piece
        if result and len(result) <= 50:
            values[name] = result
            ready.extend(dependents.get(name, ()))

    used: list[tuple[str, str]] = []
    paths: set[str] = set()
    allowed_names: set[int] = set()
    allowed_os_names: set[int] = set()
    stat_call_ids: set[int] = set()
    parents: dict[int, ast.AST] = {}
    for parent in nodes:
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
    argv_reads = {id(n.value) for n in nodes if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load)}
    has_path = False
    has_os = False
    has_os_path = False
    direct_os_stat: set[str] = set()
    attrs = {n.attr for n in nodes if isinstance(n, ast.Attribute)}
    for n in nodes:
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name in ("os", "os.path") and not a.asname:
                    has_os = True
        elif isinstance(n, ast.ImportFrom):
            if n.module == "pathlib":
                if n.level or any(a.name != "Path" or a.asname for a in n.names):
                    return None
                has_path = True
            elif n.module == "os" and not n.level:
                for a in n.names:
                    if a.asname:
                        return None
                    if a.name == "path":
                        has_os_path = True
                    elif a.name in _OS_STAT:
                        direct_os_stat.add(a.name)
            elif n.module == "os.path" and not n.level:
                for a in n.names:
                    if a.asname or a.name not in _OS_PATH_STAT:
                        return None
                    direct_os_stat.add(a.name)
    if has_path and (bound.get("Path") != 1 or attrs & _PATH_MOVES):
        return None
    if has_os and (bound.get("os", 0) + bound.get("os.path", 0) != 1):
        return None
    if has_os_path and bound.get("path") != 1:
        return None
    if any(bound.get(fn) != 1 for fn in direct_os_stat):
        return None
    path_vars: set[str] = set()
    stat_only_path_vars: set[str] = set()
    if has_path:
        for n in nodes:
            if (
                isinstance(n, ast.Assign)
                and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name)
                and bound.get(n.targets[0].id) == 1
                and isinstance(n.value, ast.Call)
                and isinstance(n.value.func, ast.Name)
                and n.value.func.id == "Path"
            ):
                path_vars.add(n.targets[0].id)
        for vname in path_vars:
            loads = [n for n in nodes if isinstance(n, ast.Name) and n.id == vname and isinstance(n.ctx, ast.Load)]
            if loads and all(
                isinstance(parents.get(id(ld)), ast.Attribute)
                and parents[id(ld)].value is ld  # type: ignore[attr-defined]
                and parents[id(ld)].attr in _PATH_STAT_ONLY  # type: ignore[attr-defined]
                for ld in loads
            ):
                stat_only_path_vars.add(vname)
    safe_replace = {
        id(n.func)
        for n in nodes
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "replace" and len(n.args) >= 2 and not n.keywords
    }
    for n in nodes:
        if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load) and not isinstance(n.value, ast.Name):
            return None
        if isinstance(n, ast.Attribute) and n.attr == "replace" and has_path and id(n) not in safe_replace:
            return None  # Path.replace(target) or aliased .replace can move a file
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div) and has_path:
            return None  # Path("a") / name
        if not isinstance(n, ast.Call):
            continue
        # Existence/stat-only calls via os.path.*, os.stat/lstat, or imported stat helpers.
        if (
            has_os
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in _OS_PATH_STAT
            and isinstance(n.func.value, ast.Attribute)
            and n.func.value.attr == "path"
            and isinstance(n.func.value.value, ast.Name)
            and n.func.value.value.id == "os"
            and len(n.args) == 1
            and not n.keywords
            and not isinstance(n.args[0], ast.Starred)
        ):
            allowed_os_names.add(id(n.func.value.value))
            stat_call_ids.add(id(n))
            continue
        if (
            has_os
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in _OS_STAT
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == "os"
            and len(n.args) == 1
            and not n.keywords
            and not isinstance(n.args[0], ast.Starred)
        ):
            allowed_os_names.add(id(n.func.value))
            stat_call_ids.add(id(n))
            continue
        if (
            has_os_path
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in _OS_PATH_STAT
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == "path"
            and len(n.args) == 1
            and not n.keywords
            and not isinstance(n.args[0], ast.Starred)
        ):
            allowed_os_names.add(id(n.func.value))
            stat_call_ids.add(id(n))
            continue
        if (
            isinstance(n.func, ast.Name)
            and n.func.id in direct_os_stat
            and len(n.args) == 1
            and not n.keywords
            and not isinstance(n.args[0], ast.Starred)
        ):
            allowed_os_names.add(id(n.func))
            stat_call_ids.add(id(n))
            continue
        if (
            has_path
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "stat"
            and not n.args
            and not n.keywords
            and (
                (isinstance(n.func.value, ast.Name) and n.func.value.id in path_vars)
                or (isinstance(n.func.value, ast.Call) and isinstance(n.func.value.func, ast.Name) and n.func.value.func.id == "Path")
            )
        ):
            stat_call_ids.add(id(n))
            continue
        if not isinstance(n.func, ast.Name) or n.func.id not in ("open", "Path"):
            continue
        if n.func.id == "Path" and not has_path:
            return None
        if any(isinstance(a, ast.Starred) for a in n.args) or not n.args:
            return None
        found = text_of(n.args[0])
        if found is None:
            return None
        allowed_names.add(id(n.func))
        if n.func.id == "Path":
            if len(n.args) != 1 or n.keywords:
                return None
            par = parents.get(id(n))
            if isinstance(par, ast.Attribute) and par.value is n and par.attr in _PATH_STAT_ONLY:
                continue  # Path(x).exists() / .is_file() / .stat() only checks metadata
            if (
                isinstance(par, ast.Assign)
                and par.value is n
                and len(par.targets) == 1
                and isinstance(par.targets[0], ast.Name)
                and par.targets[0].id in stat_only_path_vars
            ):
                continue
            paths |= found
            continue
        mode: ast.expr | None = n.args[1] if len(n.args) > 1 else None
        for k in n.keywords:
            if k.arg == "mode":
                mode = k.value
            elif k.arg not in ("encoding", "errors", "newline", "buffering"):
                return None
        if len(n.args) > 3:
            return None
        reading = mode is None or (isinstance(mode, ast.Constant) and mode.value in ("r", "rb", "rt", "br"))
        used += [(p, "read" if reading else "write") for p in found]
    for n in nodes:
        if isinstance(n, ast.Name) and n.id in ("open", "Path") and id(n) not in allowed_names and isinstance(n.ctx, ast.Load):
            return None
        if has_os and isinstance(n, ast.Name) and n.id == "os" and id(n) not in allowed_os_names and isinstance(n.ctx, ast.Load):
            return None
        if has_os_path and isinstance(n, ast.Name) and n.id == "path" and id(n) not in allowed_os_names and isinstance(n.ctx, ast.Load):
            return None
        if direct_os_stat and isinstance(n, ast.Name) and n.id in direct_os_stat and id(n) not in allowed_os_names and isinstance(n.ctx, ast.Load):
            return None
        if is_argv(n) and id(n) not in argv_reads:
            return None  # sys.argv.append(...), sys.argv[1] = ..., or another name for the list
    if attrs & _PATH_WRITES:
        used += [(p, "write") for p in paths]
    elif attrs & _PATH_READS:
        used += [(p, "read") for p in paths]
    if any(not p or "\0" in p for p, _ in used):
        return None

    # What is left must be harmless without the calls that were just accounted for.
    class Strip(ast.NodeTransformer):
        def visit_Import(self, node: ast.Import) -> ast.AST | None:
            kept = [
                a
                for a in node.names
                if not (has_os and a.name in ("os", "os.path") and not a.asname)
                and not (allowed_modules and a.name.split(".")[0] in allowed_modules)
            ]
            if not kept:
                return ast.Pass()
            return ast.Import(names=kept)

        def visit_ImportFrom(self, node: ast.ImportFrom) -> ast.AST | None:
            if node.module == "pathlib" and not node.level:
                return ast.Pass()
            if not node.level and node.module in ("os", "os.path"):
                kept = [
                    a
                    for a in node.names
                    if not (node.module == "os" and a.name == "path" and has_os_path and not a.asname)
                    and not (a.name in direct_os_stat and not a.asname)
                ]
                if not kept:
                    return ast.Pass()
                return ast.ImportFrom(module=node.module, names=kept, level=0)
            if allowed_modules and node.module and node.module.split(".")[0] in allowed_modules:
                if not any(a.name == "*" or a.name.startswith("_") or a.name in _MODULE_ATTRS or (a.asname or a.name) in _UNSAFE_NAMES for a in node.names):
                    return ast.Pass()
            if allowed_modules and node.level and not node.module:
                if all(a.name.split(".")[0] in allowed_modules and not a.name.startswith("_") and a.name not in _MODULE_ATTRS and (a.asname or a.name) not in _UNSAFE_NAMES for a in node.names):
                    return ast.Pass()
            return node

        def visit_Call(self, node: ast.Call) -> ast.AST:
            if id(node) in stat_call_ids:
                args = [self.visit(a) for a in node.args]
                if not args and isinstance(node.func, ast.Attribute):
                    args = [self.visit(node.func.value)]
                return ast.Call(func=ast.Name("print", ast.Load()), args=args, keywords=[])
            return self.generic_visit(node)

        def visit_Name(self, node: ast.Name) -> ast.AST:
            return ast.Name("print", node.ctx) if id(node) in allowed_names else node

    if not _tree_is_harmless(Strip().visit(tree)):
        return None
    return used


@lru_cache(maxsize=256)
def imported_modules(code: str) -> set[str]:
    out: set[str] = set()
    for n in python_nodes(code):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module:
            out.add(n.module.split(".")[0])
    return out


@lru_cache(maxsize=512)
def imported_module_specs(code: str) -> tuple[tuple[int, str, list[str]], ...]:
    """Return (level, module_name, imported_names) for every import statement."""
    out: list[tuple[int, str, list[str]]] = []
    for n in python_nodes(code):
        if isinstance(n, ast.Import):
            for a in n.names:
                out.append((0, a.name, []))
        elif isinstance(n, ast.ImportFrom):
            out.append((n.level, n.module or "", [a.name for a in n.names]))
    return tuple(out)


def javascript_is_harmless(code: str) -> bool:
    return not re.search(r"require|import|process|global|Function|constructor|prototype|Reflect|Bun|Deno|[\[\]\\`]", code)


# Linear-time, zero-backtracking quote closing scanners (always match; group(1) present iff closed).
# Single-line (JS/Lua/Awk): allows \\\n line continuations, stops at unescaped \n or EOF.
_SL_DQ_SCAN_RE = re.compile(r'[^"\\\n]*(?:\\[\s\S][^"\\\n]*)*(?:(")|\\?(?=\n|\Z))')
_SL_SQ_SCAN_RE = re.compile(r"[^'\\\n]*(?:\\[\s\S][^'\\\n]*)*(?:(')|\\?(?=\n|\Z))")
# Multi-line (Ruby/Perl/awk_risk): spans newlines, stops at closing quote or EOF.
_ML_DQ_SCAN_RE = re.compile(r'[^"\\]*(?:\\[\s\S][^"\\]*)*(?:(")|\\?\Z)')
_ML_SQ_SCAN_RE = re.compile(r"[^'\\]*(?:\\[\s\S][^'\\]*)*(?:(')|\\?\Z)")
_ML_BT_SCAN_RE = re.compile(r"[^`\\]*(?:\\[\s\S][^`\\]*)*(?:(`)|\\?\Z)")

_AWK_PRINT_RE = re.compile(r"\bprintf?\b")
_AWK_STMT_SPLIT_RE = re.compile(r"[;}\n]")


def _mask_awk_strings(program: str) -> str:
    """Replace contents of double-quoted Awk strings with 's' in strict O(N) time."""
    if '"' not in program:
        return program
    out: list[str] = []
    pos = 0
    n = len(program)
    dead_dq = -1
    while pos < n:
        q = program.find('"', pos)
        if q < 0:
            out.append(program[pos:])
            break
        if q > pos:
            out.append(program[pos:q])
        if q < dead_dq:
            out.append('"')
            pos = q + 1
            continue
        sm = _ML_DQ_SCAN_RE.match(program, q + 1)
        if sm is not None and sm.group(1):
            out.append('"' + "s" * (sm.end() - q - 2) + '"')
            pos = sm.end()
        else:
            dead_dq = sm.end() if sm is not None else n
            out.append('"')
            pos = q + 1
    return "".join(out)


def awk_risk(program: str) -> str | None:
    """Awk features that run commands, touch files, or read the environment."""
    text = _mask_awk_strings(program)
    for label, rx in (
        ("system()", r"\bsystem\s*\("),
        ("getline", r"\bgetline\b"),
        ("pipe", r"(?<!\|)\|(?!\|)&?"),
        ("environment", r"\bENVIRON\b"),
        ("extension", r"@\s*(?:load|include)"),
    ):
        if re.search(rx, text):
            return label
    if ">" in text:
        for seg in _AWK_STMT_SPLIT_RE.split(text):
            if ">" in seg:
                pm = _AWK_PRINT_RE.search(seg)
                if pm and ">" in seg[pm.end() :]:
                    return "file output"
    return None


def sed_script_files(script: str) -> tuple[bool, list[tuple[str, str]]]:
    """Return (understood, [(command, file)]) for file and exec commands in a sed script."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(script)
    last_rb = script.rfind("]")

    def delimited(pos: int, delim: str) -> int:
        in_class = False
        while pos < n:
            ch = script[pos]
            if ch == "\\":
                pos += 2
                continue
            if ch == "[" and not in_class:
                in_class = last_rb >= pos + 2
            elif ch == "]":
                in_class = False
            elif ch == delim and not in_class:
                return pos + 1
            pos += 1
        return -1

    def address(pos: int) -> int:
        while pos < n:
            ch = script[pos]
            if ch in " \t,!~+$0123456789":
                pos += 1
            elif ch == "/" or (ch == "\\" and pos + 1 < n):
                start = pos + (1 if ch == "/" else 2)
                pos = delimited(start, script[start - 1])
                if pos < 0:
                    return -1
                while pos < n and script[pos] in "IM":
                    pos += 1
            else:
                return pos
        return pos

    def rest_of_line(pos: int) -> int:
        end = script.find("\n", pos)
        return n if end < 0 else end

    while i < n:
        if script[i] in " \t\n;{}":
            i += 1
            continue
        if script[i] == "#":
            i = rest_of_line(i)
            continue
        i = address(i)
        if i < 0:
            return False, out
        if i >= n:
            break
        cmd = script[i]
        i += 1
        if cmd in "sy":
            if i >= n:
                return False, out
            delim = script[i]
            mid = delimited(i + 1, delim)
            end = delimited(mid, delim) if mid > 0 else -1
            if end < 0:
                return False, out
            i = end
            while cmd == "s" and i < n and script[i] in "gpiImMe0123456789w":
                if script[i] == "e":
                    out.append(("e", ""))
                if script[i] == "w":
                    stop = rest_of_line(i)
                    out.append(("w", script[i + 1 : stop].strip()))
                    i = stop
                    break
                i += 1
        elif cmd == "e":
            stop = rest_of_line(i)
            out.append(("e", script[i:stop].strip()))
            i = stop
        elif cmd in "rRwW":
            stop = rest_of_line(i)
            out.append((cmd.lower(), script[i:stop].strip()))
            i = stop
        elif cmd in "aic":
            i = rest_of_line(i)
        elif cmd in ":btT":
            while i < n and script[i] not in ";\n}":
                i += 1
        elif cmd in "=dDgGhHnNpPxzlqQF{}":
            continue
        else:
            return False, out
    return True, out


# --------------------------------------------------------------------------- multi-language session script inspection

JS_LANGS = frozenset(
    "node nodejs bun deno tsx ts-node ts-node-esm vite-node esno zx jest vitest mocha ava nodemon".split()
)
SCRIPT_INSPECT_LANGS = JS_LANGS | frozenset("ruby perl lua luajit awk gawk mawk nawk sed gsed".split())

_SECRET_ENV_KEY_RE = re.compile(
    r"(?:secret|token|key|pass(?:word|wd)?|cred|auth|private|aws|github|gitlab|openai|anthropic|stripe|api_key|database_url)",
    re.I,
)
_JS_KEYWORDS = frozenset("if for while switch catch function return typeof delete void new await yield".split())
_JS_REGEX_PREV_KEYWORDS = frozenset(
    "return case throw typeof void delete in instanceof of new yield await do else".split()
)
_JS_OPENER_RE = re.compile(r"""//|/\*|["'`/]""")
_JS_OPENER_TPL_RE = re.compile(r"""//|/\*|["'`/{}]""")
_TPL_PART_RE = re.compile(r"\\[\s\S]|`|\$\{")
_HASH_OPENER_RE = re.compile(r"""["'`#]""")
_AWK_OPENER_RE = re.compile(r"""["#]""")
_LUA_OPENER_RE = re.compile(r"""--\[\[|--|\[\[|["']""")
_JS_REGEX_STEP_RE = re.compile(r"""[^/\\\[\n]*(?:\\[^\n][^/\\\[\n]*)*(?:(/)|(\[)|\\?(?=\n|\Z))""")
_JS_RCLASS_SCAN_RE = re.compile(r"""[^\]\\\n]*(?:\\[^\n][^\]\\\n]*)*(?:(\])|\\?(?=\n|\Z))""")
_JS_REGEX_FLAGS_RE = re.compile(r"[a-zA-Z]*")
_PCALL_CALLEE_RE = re.compile(r"(?:^|[,;(\s])([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*)\s*$")

_MAX_STR_LEN = 8192
_MAX_VALS = 16
_MAX_EVAL_DEPTH = 14


@dataclass
class ScriptActions:
    """Concrete file, command, and import actions extracted from a non-Python/non-shell session script."""

    paths: list[tuple[str, str]] = field(default_factory=list)
    shell_cmds: list[str] = field(default_factory=list)
    argv_cmds: list[list[str]] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    secret_env: list[str] = field(default_factory=list)
    destructive_rm: list[str] = field(default_factory=list)
    opaque_exec: list[str] = field(default_factory=list)
    unverified: bool = False


def _prev_allows_regex(text: str, pos: int) -> bool:
    """Return True if a '/' at ``pos`` in JS source can begin a regex literal."""
    i = pos - 1
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    if i < 0:
        return True
    ch = text[i]
    if ch in "([,{;=!:?&|+-*%^~<>/":
        if ch in "+-" and i > 0 and text[i - 1] == ch:
            return False  # postfix ++ / --
        return True
    if ch in ")]}\"'`":
        return False
    if ch.isalnum() or ch in "_$":
        end = i + 1
        limit = max(-1, end - 12)
        while i > limit and (text[i].isalnum() or text[i] in "_$"):
            i -= 1
        if i == limit and i >= 0 and (text[i].isalnum() or text[i] in "_$"):
            return False
        return text[i + 1 : end] in _JS_REGEX_PREV_KEYWORDS
    return False


def _scan_js_regex(code: str, start: int, dead_slash: int, dead_rb: int) -> tuple[int, int, int]:
    """Scan a JS regex literal starting at ``start`` ('/') in amortized O(1) with monotonic fail bounds."""
    n = len(code)
    if start < dead_slash or start + 1 >= n or code[start + 1] in "/\n":
        return -1, dead_slash, dead_rb
    p = start + 1
    while p < n:
        rm = _JS_REGEX_STEP_RE.match(code, p)
        if rm is None:
            return -1, dead_slash, dead_rb
        if rm.group(1):
            fm = _JS_REGEX_FLAGS_RE.match(code, rm.end())
            return (fm.end() if fm else rm.end()), dead_slash, dead_rb
        if rm.group(2):
            lb = rm.end() - 1
            if lb < dead_rb:
                return -1, dead_slash, dead_rb
            cm = _JS_RCLASS_SCAN_RE.match(code, rm.end())
            if cm is None or not cm.group(1):
                end_pos = cm.end() if cm else n
                return -1, dead_slash, max(dead_rb, end_pos)
            p = cm.end()
            continue
        return -1, max(dead_slash, rm.end()), dead_rb
    return -1, max(dead_slash, n), dead_rb


def _strip_comments_c(code: str) -> str:
    """Strict O(N) JS/TS comment stripper preserving strings, template literals, and regex literals."""
    out: list[str] = []
    n = len(code)
    pos = 0
    tpl_braces: list[int] = []  # nesting depths of '{' inside active template ${...}
    dead_dq = -1
    dead_sq = -1
    dead_block = False
    dead_slash = -1
    dead_rb = -1

    while pos < n:
        m = (_JS_OPENER_TPL_RE if tpl_braces else _JS_OPENER_RE).search(code, pos)
        if not m:
            out.append(code[pos:])
            break
        start, end = m.span()
        if start > pos:
            out.append(code[pos:start])
        tok = m.group(0)
        if tok == "{":
            tpl_braces[-1] += 1
            out.append("{")
            pos = end
        elif tok == "}":
            tpl_braces[-1] -= 1
            out.append("}")
            if tpl_braces[-1] == 0:
                tpl_braces.pop()
                pos = _consume_tpl_body(code, end, out, tpl_braces)
            else:
                pos = end
        elif tok == "//":
            nl = code.find("\n", end)
            pos = n if nl < 0 else nl
        elif tok == "/*":
            if not dead_block:
                cl = code.find("*/", end)
                if cl >= 0:
                    out.append(" ")
                    pos = cl + 2
                    continue
                dead_block = True
            out.append("/")
            pos = start + 1
        elif tok == '"':
            if start < dead_dq:
                out.append('"')
                pos = end
            else:
                sm = _SL_DQ_SCAN_RE.match(code, end)
                if sm is not None and sm.group(1):
                    out.append(code[start : sm.end()])
                    pos = sm.end()
                else:
                    dead_dq = sm.end() if sm is not None else n
                    out.append('"')
                    pos = end
        elif tok == "'":
            if start < dead_sq:
                out.append("'")
                pos = end
            else:
                sm = _SL_SQ_SCAN_RE.match(code, end)
                if sm is not None and sm.group(1):
                    out.append(code[start : sm.end()])
                    pos = sm.end()
                else:
                    dead_sq = sm.end() if sm is not None else n
                    out.append("'")
                    pos = end
        elif tok == "`":
            out.append("`")
            pos = _consume_tpl_body(code, end, out, tpl_braces)
        else:  # tok == "/"
            if _prev_allows_regex(code, start):
                r_end, dead_slash, dead_rb = _scan_js_regex(code, start, dead_slash, dead_rb)
                if r_end > start:
                    out.append(code[start:r_end])
                    pos = r_end
                    continue
            out.append("/")
            pos = end
    return "".join(out)


def _strip_comments_hash(code: str) -> str:
    """Strict O(N) Ruby/Perl comment stripper preserving single/double/backtick strings."""
    out: list[str] = []
    n = len(code)
    pos = 0
    dead_q = {'"': -1, "'": -1, "`": -1}
    scan_q = {'"': _ML_DQ_SCAN_RE, "'": _ML_SQ_SCAN_RE, "`": _ML_BT_SCAN_RE}
    while pos < n:
        m = _HASH_OPENER_RE.search(code, pos)
        if not m:
            out.append(code[pos:])
            break
        start, end = m.span()
        if start > pos:
            out.append(code[pos:start])
        tok = m.group(0)
        if tok == "#":
            if start > 0 and code[start - 1] == "$":
                out.append("#")
                pos = end
            else:
                nl = code.find("\n", end)
                pos = n if nl < 0 else nl
        elif start < dead_q[tok]:
            out.append(tok)
            pos = end
        else:
            sm = scan_q[tok].match(code, end)
            if sm is not None and sm.group(1):
                out.append(code[start : sm.end()])
                pos = sm.end()
            else:
                dead_q[tok] = sm.end() if sm is not None else n
                out.append(tok)
                pos = end
    return "".join(out)


def _strip_comments_awk(code: str) -> str:
    """Strict O(N) Awk comment stripper preserving double-quoted strings (single-quoted regex/text untouched)."""
    out: list[str] = []
    n = len(code)
    pos = 0
    dead_dq = -1
    while pos < n:
        m = _AWK_OPENER_RE.search(code, pos)
        if not m:
            out.append(code[pos:])
            break
        start, end = m.span()
        if start > pos:
            out.append(code[pos:start])
        tok = m.group(0)
        if tok == "#":
            nl = code.find("\n", end)
            pos = n if nl < 0 else nl
        elif start < dead_dq:
            out.append('"')
            pos = end
        else:
            sm = _SL_DQ_SCAN_RE.match(code, end)
            if sm is not None and sm.group(1):
                out.append(code[start : sm.end()])
                pos = sm.end()
            else:
                dead_dq = sm.end() if sm is not None else n
                out.append('"')
                pos = end
    return "".join(out)


def _strip_comments_lua(code: str) -> str:
    """Strict O(N) Lua comment stripper preserving quoted and [[...]] long strings."""
    out: list[str] = []
    n = len(code)
    pos = 0
    dead_dq = -1
    dead_sq = -1
    dead_long = False
    while pos < n:
        m = _LUA_OPENER_RE.search(code, pos)
        if not m:
            out.append(code[pos:])
            break
        start, end = m.span()
        if start > pos:
            out.append(code[pos:start])
        tok = m.group(0)
        if tok == "--[[":
            if not dead_long:
                cl = code.find("]]", end)
                if cl >= 0:
                    out.append(" ")
                    pos = cl + 2
                    continue
                dead_long = True
            nl = code.find("\n", end)
            pos = n if nl < 0 else nl
        elif tok == "--":
            nl = code.find("\n", end)
            pos = n if nl < 0 else nl
        elif tok == "[[":
            if not dead_long:
                cl = code.find("]]", end)
                if cl >= 0:
                    out.append(code[start : cl + 2])
                    pos = cl + 2
                    continue
                dead_long = True
            out.append("[[")
            pos = end
        elif tok == '"':
            if start < dead_dq:
                out.append('"')
                pos = end
            else:
                sm = _SL_DQ_SCAN_RE.match(code, end)
                if sm is not None and sm.group(1):
                    out.append(code[start : sm.end()])
                    pos = sm.end()
                else:
                    dead_dq = sm.end() if sm is not None else n
                    out.append('"')
                    pos = end
        else:  # tok == "'"
            if start < dead_sq:
                out.append("'")
                pos = end
            else:
                sm = _SL_SQ_SCAN_RE.match(code, end)
                if sm is not None and sm.group(1):
                    out.append(code[start : sm.end()])
                    pos = sm.end()
                else:
                    dead_sq = sm.end() if sm is not None else n
                    out.append("'")
                    pos = end
    return "".join(out)


def _consume_tpl_body(code: str, pos: int, out: list[str], tpl_braces: list[int]) -> int:
    """Copy raw JS template literal body until closing backtick or ``${``."""
    n = len(code)
    seg_start = pos
    while pos < n:
        m = _TPL_PART_RE.search(code, pos)
        if not m:
            out.append(code[seg_start:])
            return n
        tok = m.group(0)
        if tok.startswith("\\"):
            pos = m.end()
            continue
        if tok == "`":
            out.append(code[seg_start : m.end()])
            return m.end()
        # tok == "${"
        out.append(code[seg_start : m.end()])
        tpl_braces.append(1)
        return m.end()
    out.append(code[seg_start:])
    return n


def _strip_comments(code: str, style: str) -> str:
    """Strip comments while preserving string literals (style: 'c', 'hash', 'awk', or 'lua')."""
    if style == "c":
        return _strip_comments_c(code)
    if style == "awk":
        return _strip_comments_awk(code)
    if style == "hash":
        return _strip_comments_hash(code)
    if style == "lua":
        return _strip_comments_lua(code)
    return code


_TOK_C_RE = re.compile(
    r"""(?P<q>["'])"""
    r"""|(?P<bt>`)"""
    r"""|(?P<slash>/)"""
    r"""|(?P<id>[A-Za-z_$][\w$]*)"""
    r"""|(?P<dot>\?\.|\.)"""
    r"""|(?P<brk>[()\[\]{}])"""
    r"""|(?P<ws>\s+)"""
    r"""|(?P<other>[^\sA-Za-z_$"'`/\.()\[\]{}?]+|\?)"""
)
_TOK_HASH_RE = re.compile(
    r"""(?P<q>["'`])"""
    r"""|(?P<id>[A-Za-z_$][\w$]*)"""
    r"""|(?P<dot>\.|::|->)"""
    r"""|(?P<brk>[()\[\]{}])"""
    r"""|(?P<ws>\s+)"""
    r"""|(?P<other>[^\sA-Za-z_$"'`\.:\-()\[\]{}]+|[:\-])"""
)
_TOK_LUA_RE = re.compile(
    r"""(?P<q>["'])"""
    r"""|(?P<lstr>\[\[)"""
    r"""|(?P<id>[A-Za-z_]\w*)"""
    r"""|(?P<dot>\.)"""
    r"""|(?P<brk>[()\[\]{}])"""
    r"""|(?P<ws>\s+)"""
    r"""|(?P<other>[^\sA-Za-z_"'`\.()\[\]{}]+|`)"""
)
_TOK_AWK_RE = re.compile(
    r"""(?P<q>")"""
    r"""|(?P<id>[A-Za-z_]\w*)"""
    r"""|(?P<brk>[()\[\]{}])"""
    r"""|(?P<ws>\s+)"""
    r"""|(?P<other>[^\sA-Za-z_"()\[\]{}]+)"""
)


def _trim_span(code: str, lo: int, hi: int) -> tuple[int, int]:
    while lo < hi and code[lo] in " \t\r\n":
        lo += 1
    while hi > lo and code[hi - 1] in " \t\r\n":
        hi -= 1
    return lo, hi


class _CodeIndex:
    """Single-pass O(N) structural index of strings, matched brackets, and call sites."""

    __slots__ = ("code", "style", "close_of", "open_of", "str_end", "str_start", "raw_starts", "raw_ends", "calls", "bracket_calls")

    def __init__(self, code: str, style: str) -> None:
        self.code = code
        self.style = style
        self.close_of: dict[int, int] = {}
        self.open_of: dict[int, int] = {}
        self.str_end: dict[int, int] = {}
        self.str_start: dict[int, int] = {}
        self.raw_starts: list[int] = []
        self.raw_ends: list[int] = []
        self.calls: list[tuple[str, int, int]] = []
        self.bracket_calls: list[tuple[str, int, int, int, int]] = []

    @classmethod
    def build(cls, code: str, style: str = "c") -> "_CodeIndex":
        idx = cls(code, style)
        if style == "c":
            tok_re = _TOK_C_RE
            scan_map = {'"': _SL_DQ_SCAN_RE, "'": _SL_SQ_SCAN_RE}
        elif style == "lua":
            tok_re = _TOK_LUA_RE
            scan_map = {'"': _SL_DQ_SCAN_RE, "'": _SL_SQ_SCAN_RE}
        elif style == "awk":
            tok_re = _TOK_AWK_RE
            scan_map = {'"': _SL_DQ_SCAN_RE}
        else:
            tok_re = _TOK_HASH_RE
            scan_map = {'"': _ML_DQ_SCAN_RE, "'": _ML_SQ_SCAN_RE, "`": _ML_BT_SCAN_RE}
        n = len(code)
        pos = 0
        # Stack items: (open_ch, open_pos, meta)
        stack: list[tuple[str, int, Any]] = []
        raw_calls: list[list[Any]] = []
        raw_bcalls: list[list[Any]] = []
        chain: list[str] = []
        expect_prop = False
        opt_dot = False
        prev_was_func = False
        last_member: tuple[str, int, int] | None = None
        last_paren: tuple[int, int] | None = None
        close_to_open = {")": "(", "]": "[", "}": "{"}
        dead_q = {'"': -1, "'": -1, "`": -1}
        dead_lua_long = False
        dead_slash = -1
        dead_rb = -1

        def scan_tpl(tpl_start: int, cur: int) -> int:
            seg = cur
            while cur < n:
                tm = _TPL_PART_RE.search(code, cur)
                if not tm:
                    idx.raw_starts.append(seg)
                    idx.raw_ends.append(n)
                    idx.str_end[tpl_start] = n
                    return n
                tt = tm.group(0)
                if tt.startswith("\\"):
                    cur = tm.end()
                    continue
                if tt == "`":
                    idx.raw_starts.append(seg)
                    idx.raw_ends.append(tm.end())
                    idx.str_end[tpl_start] = tm.end()
                    idx.str_start[tm.end() - 1] = tpl_start
                    return tm.end()
                # "${"
                if tm.start() > seg:
                    idx.raw_starts.append(seg)
                    idx.raw_ends.append(tm.start())
                stack.append(("{", tm.end() - 1, ("tpl", tpl_start)))
                return tm.end()
            idx.str_end[tpl_start] = n
            return n

        while pos < n:
            m = tok_re.match(code, pos)
            if not m:
                pos += 1
                chain.clear()
                expect_prop = False
                opt_dot = False
                prev_was_func = False
                last_member = None
                last_paren = None
                continue
            kind = m.lastgroup
            start, end = m.span()
            pos = end
            if kind == "ws":
                continue
            if kind == "q":
                q = m.group(0)
                if start >= dead_q[q]:
                    sm = scan_map[q].match(code, end)
                    if sm is not None and sm.group(1):
                        s_end = sm.end()
                        idx.str_end[start] = s_end
                        idx.str_start[s_end - 1] = start
                        idx.raw_starts.append(start)
                        idx.raw_ends.append(s_end)
                        pos = s_end
                    else:
                        dead_q[q] = sm.end() if sm is not None else n
                chain.clear()
                expect_prop = False
                opt_dot = False
                prev_was_func = False
                last_member = None
                last_paren = None
                continue
            if kind == "lstr":
                if not dead_lua_long:
                    cl = code.find("]]", end)
                    if cl >= 0:
                        s_end = cl + 2
                        idx.str_end[start] = s_end
                        idx.str_start[s_end - 1] = start
                        idx.raw_starts.append(start)
                        idx.raw_ends.append(s_end)
                        pos = s_end
                    else:
                        dead_lua_long = True
                chain.clear()
                expect_prop = False
                opt_dot = False
                prev_was_func = False
                last_member = None
                last_paren = None
                continue
            if kind == "bt":
                chain.clear()
                expect_prop = False
                opt_dot = False
                prev_was_func = False
                last_member = None
                last_paren = None
                pos = scan_tpl(start, end)
                continue
            if kind == "slash":
                if _prev_allows_regex(code, start):
                    r_end, dead_slash, dead_rb = _scan_js_regex(code, start, dead_slash, dead_rb)
                    if r_end > start:
                        idx.str_end[start] = r_end
                        idx.str_start[r_end - 1] = start
                        idx.raw_starts.append(start)
                        idx.raw_ends.append(r_end)
                        pos = r_end
                chain.clear()
                expect_prop = False
                opt_dot = False
                prev_was_func = False
                last_member = None
                last_paren = None
                continue
            if kind == "id":
                ident = m.group(0)
                if expect_prop and chain:
                    chain.append(ident)
                    expect_prop = False
                    opt_dot = False
                else:
                    if prev_was_func:
                        chain.clear()
                    else:
                        chain = [ident]
                    expect_prop = False
                    opt_dot = False
                prev_was_func = ident == "function"
                last_member = None
                last_paren = None
                continue
            if kind == "dot":
                tok = m.group(0)
                if chain and not expect_prop:
                    expect_prop = True
                    opt_dot = tok == "?."
                else:
                    chain.clear()
                    expect_prop = False
                    opt_dot = False
                prev_was_func = False
                last_member = None
                last_paren = None
                continue
            if kind == "brk":
                ch = m.group(0)
                if ch == "(":
                    meta: Any = None
                    if chain and (not expect_prop or opt_dot):
                        callee = ".".join(chain)
                        if callee not in _JS_KEYWORDS:
                            slot = len(raw_calls)
                            raw_calls.append([callee, start, -1])
                            meta = ("call", slot)
                    elif last_member is not None:
                        slot = len(raw_bcalls)
                        raw_bcalls.append([last_member[0], last_member[1], last_member[2], start, -1])
                        meta = ("bcall", slot)
                    elif last_paren is not None and last_paren[1] - last_paren[0] <= 256:
                        inner_s = code[last_paren[0] + 1 : last_paren[1]]
                        pm = _PCALL_CALLEE_RE.search(inner_s)
                        if pm:
                            callee = re.sub(r"\s+|\?", "", pm.group(1))
                            if callee and callee not in _JS_KEYWORDS:
                                slot = len(raw_calls)
                                raw_calls.append([callee, start, -1])
                                meta = ("call", slot)
                    stack.append(("(", start, meta))
                elif ch == "[":
                    meta = ("member", ".".join(chain)) if (chain and not expect_prop) else None
                    stack.append(("[", start, meta))
                elif ch == "{":
                    stack.append(("{", start, None))
                else:
                    want = close_to_open[ch]
                    matched = None
                    # Bounded lookback (max 4) prevents O(N^2) on pathological mismatched brackets.
                    if stack:
                        if stack[-1][0] == want:
                            matched = stack.pop()
                        else:
                            for back in range(2, min(5, len(stack) + 1)):
                                if stack[-back][0] == want:
                                    del stack[-back + 1 :]
                                    matched = stack.pop()
                                    break
                    if matched is not None:
                        _och, opos, meta = matched
                        idx.close_of[opos] = start
                        idx.open_of[start] = opos
                        if ch == ")":
                            if meta is not None:
                                if meta[0] == "call":
                                    raw_calls[meta[1]][2] = start
                                elif meta[0] == "bcall":
                                    raw_bcalls[meta[1]][4] = start
                            last_paren = (opos, start)
                            last_member = None
                        elif ch == "]":
                            last_member = (meta[1], opos + 1, start) if (meta and meta[0] == "member") else None
                            last_paren = None
                        elif ch == "}":
                            last_member = None
                            last_paren = None
                            if meta and meta[0] == "tpl":
                                chain.clear()
                                expect_prop = False
                                opt_dot = False
                                prev_was_func = False
                                pos = scan_tpl(meta[1], end)
                                continue
                    else:
                        last_member = None
                        last_paren = None
                    chain.clear()
                    expect_prop = False
                    opt_dot = False
                    prev_was_func = False
                    continue
                chain.clear()
                expect_prop = False
                opt_dot = False
                prev_was_func = False
                last_member = None
                last_paren = None
                continue
            # kind == "other"
            chain.clear()
            expect_prop = False
            opt_dot = False
            prev_was_func = False
            last_member = None
            last_paren = None

        idx.calls = [(c[0], c[1], c[2]) for c in raw_calls if c[2] >= 0]
        idx.bracket_calls = [(b[0], b[1], b[2], b[3], b[4]) for b in raw_bcalls if b[4] >= 0]
        return idx

    def in_string(self, pos: int) -> bool:
        """O(log S) check whether ``pos`` falls inside a raw string or regex literal."""
        i = bisect_right(self.raw_starts, pos) - 1
        return i >= 0 and self.raw_starts[i] <= pos < self.raw_ends[i]

    def split_spans(self, start: int, end: int, sep: str = ",", max_parts: int = 0) -> list[tuple[int, int]]:
        """Split ``code[start:end]`` by top-level ``sep`` in O(depth-0 tokens) using precomputed jumps."""
        code = self.code
        close_of = self.close_of
        str_end = self.str_end
        sep_len = len(sep)
        sep0 = sep[0]
        parts: list[tuple[int, int]] = []
        cur = start
        i = start
        unmatched_depth = 0
        while i < end:
            s_end = str_end.get(i)
            if s_end is not None and s_end <= end:
                i = s_end
                continue
            c_end = close_of.get(i)
            if c_end is not None and c_end < end:
                i = c_end + 1
                continue
            ch = code[i]
            if ch in "([{":
                unmatched_depth += 1
            elif ch in ")]}":
                unmatched_depth = max(0, unmatched_depth - 1)
            elif unmatched_depth == 0 and ch == sep0 and i + sep_len <= end and code.startswith(sep, i):
                # Avoid splitting on '++' when sep is '+' or '..' when sep is '.'
                if sep == "+" and ((i + 1 < end and code[i + 1] == "+") or (i > start and code[i - 1] == "+")):
                    i += 1
                    continue
                if sep == "." and ((i + 1 < end and code[i + 1] == ".") or (i > start and code[i - 1] == ".")):
                    i += 1
                    continue
                lo, hi = _trim_span(code, cur, i)
                if lo < hi:
                    parts.append((lo, hi))
                    if max_parts and len(parts) >= max_parts:
                        return parts
                i += sep_len
                cur = i
                continue
            i += 1
        lo, hi = _trim_span(code, cur, end)
        if lo < hi:
            parts.append((lo, hi))
        return parts


def _read_balanced(code: str, open_idx: int, open_ch: str = "(", close_ch: str = ")") -> tuple[str, int] | None:
    """Read balanced delimiter content starting at open_idx, skipping quoted strings."""
    n = len(code)
    if open_idx >= n or code[open_idx] != open_ch:
        return None
    depth = 0
    i = open_idx
    while i < n:
        ch = code[i]
        if ch in "'\"`":
            q = ch
            i += 1
            while i < n:
                if code[i] == "\\":
                    i += 2
                    continue
                if code[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return code[open_idx + 1 : i], i + 1
        i += 1
    return None


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split text by sep at nesting depth 0 outside quotes."""
    idx = _CodeIndex.build(text, "c")
    return [text[lo:hi] for lo, hi in idx.split_spans(0, len(text), sep)]


def _iter_calls(code: str) -> list[tuple[str, str]]:
    """Return (callee_name, raw_arg_string) for function/method calls in code (linear-time index)."""
    idx = _CodeIndex.build(code, "c")
    return [(callee, code[o + 1 : c]) for callee, o, c in idx.calls]


def _unquote(expr: str) -> str | None:
    """Decode a single/double/backtick or Lua [[...]] string literal."""
    s = expr.strip()
    if len(s) >= 4 and s.startswith("[[") and s.endswith("]]"):
        return s[2:-2]
    if len(s) < 2 or s[0] not in "'\"`" or s[-1] != s[0]:
        return None
    q = s[0]
    inner = s[1:-1]
    if q == "`" and "${" in inner:
        return None
    out: list[str] = []
    i, n = 0, len(inner)
    esc = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"', "`": "`"}
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            out.append(esc.get(nxt, nxt))
            i += 2
        elif ch == q:
            return None  # unescaped quote inside -> not a single literal
        else:
            out.append(ch)
            i += 1
    return "".join(out)


@dataclass
class _EvalCtx:
    idx: _CodeIndex
    env: dict[str, set[str]]
    home: str
    script_path: str = ""
    script_dir: str = ""
    cwd: str = ""
    argv: tuple[str, ...] = ()
    env_vars: dict[str, str] = field(default_factory=dict)
    concat_op: str = "+"
    lang_family: str = "js"
    path_mods: frozenset[str] = frozenset({"path"})
    os_mods: frozenset[str] = frozenset({"os"})
    url_mods: frozenset[str] = frozenset({"url"})
    fn_alias: dict[str, tuple[str, str]] = field(default_factory=dict)
    scoped_env: list[tuple[int, int, dict[str, set[str]]]] = field(default_factory=list)


def _cartesian_join(parts: list[set[str]], joiner: str = "") -> set[str]:
    out: set[str] = {""}
    for idx_p, p in enumerate(parts):
        if not p:
            return set()
        nxt: set[str] = set()
        for a in out:
            for b in p:
                val = (a + joiner + b) if idx_p else b
                if len(val) <= _MAX_STR_LEN:
                    nxt.add(val)
                if len(nxt) > _MAX_VALS:
                    return set()
        out = nxt
        if not out:
            return set()
    return out


def _norm_join(items: list[set[str]], resolve_cwd: str = "") -> set[str]:
    if not items or any(not x for x in items):
        return set()
    acc: set[str] = {""}
    for idx_p, part in enumerate(items):
        nxt: set[str] = set()
        for a in acc:
            for b in part:
                joined = os.path.join(a, b) if idx_p else b
                if len(joined) <= _MAX_STR_LEN:
                    nxt.add(joined)
                if len(nxt) > _MAX_VALS:
                    return set()
        acc = nxt
        if not acc:
            return set()
    out: set[str] = set()
    for p in acc:
        if resolve_cwd and not os.path.isabs(p):
            p = os.path.join(resolve_cwd, p)
        out.add(os.path.normpath(p))
    return out


def _lookup_env_var(name: str, ectx: _EvalCtx) -> set[str]:
    if name == "HOME":
        return {ectx.home}
    if name in ectx.env_vars:
        return {ectx.env_vars[name]}
    return set()


def _lookup_var(name: str, ectx: _EvalCtx, pos: int) -> set[str]:
    out: set[str] = set()
    if pos >= 0 and ectx.scoped_env:
        for lo, hi, senv in ectx.scoped_env:
            if lo <= pos <= hi and name in senv:
                out |= senv[name]
    if name in ectx.env:
        out |= ectx.env[name]
    return out if len(out) <= _MAX_VALS else set()


_EVAL_ENV_RE = re.compile(
    r"""(?:(?:process|Bun)\.env\.([A-Za-z_]\w*)"""
    r"""|(?:process|Bun)\.env\s*\[\s*(['"])([A-Za-z_]\w*)\2\s*\]"""
    r"""|Deno\.env\.get\s*\(\s*(['"])([A-Za-z_]\w*)\4\s*\)"""
    r"""|ENV\s*\[\s*(['"])([A-Za-z_]\w*)\6\s*\]"""
    r"""|\$ENV\s*\{\s*['"]?([A-Za-z_]\w*)['"]?\s*\}"""
    r"""|os\.getenv\s*\(\s*(['"])([A-Za-z_]\w*)\9\s*\))"""
)
_EVAL_ARGV_RE = re.compile(r"process\.argv\s*\[\s*(\d+)\s*\]")
_EVAL_NEW_URL_RE = re.compile(r"new\s+URL\s*\(")
_EVAL_BUF_FROM_RE = re.compile(r"Buffer\.from\s*\(")
_EVAL_TOSTRING_RE = re.compile(r"\s*\.toString\s*\([^)]*\)")
_EVAL_JOIN_RE = re.compile(r"\.join\s*\(")
_EVAL_PATHNAME_RE = re.compile(r"Pathname(?:\.new)?\s*\(")
_EVAL_CALL_RE = re.compile(r"([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.|::|->)\s*[A-Za-z_$][\w$]*)*)\s*\(")


def _eval_span(lo: int, hi: int, ectx: _EvalCtx, *, pos: int = -1, depth: int = 0) -> set[str]:
    """Resolve constant string/path expressions within ``ectx.idx.code[lo:hi]``."""
    if depth > _MAX_EVAL_DEPTH or lo >= hi:
        return set()
    idx = ectx.idx
    code = idx.code
    lo, hi = _trim_span(code, lo, hi)
    if lo >= hi:
        return set()

    # Unwrap balanced outer parentheses in O(1)
    while lo < hi and code[lo] == "(" and idx.close_of.get(lo) == hi - 1:
        lo, hi = _trim_span(code, lo + 1, hi - 1)
    if lo >= hi:
        return set()

    # Single string literal (O(1) boundary check)
    if idx.str_end.get(lo) == hi and code[lo] in "'\"`[":
        if code[lo] == "`":
            return _eval_js_template(lo, hi, ectx, pos=pos, depth=depth)
        lit = _unquote(code[lo:hi])
        return {lit} if (lit is not None and len(lit) <= _MAX_STR_LEN) else set()

    # Fast check for huge non-string expressions without top-level concat
    span_len = hi - lo
    if span_len > _MAX_STR_LEN * 2:
        return set()

    # Top-level concatenation (+, ., ..) using O(1) bracket/string jumps
    if ectx.concat_op and code.find(ectx.concat_op, lo, hi) >= 0:
        parts = idx.split_spans(lo, hi, ectx.concat_op)
        if len(parts) > 1:
            resolved = [_eval_span(p_lo, p_hi, ectx, pos=pos, depth=depth + 1) for p_lo, p_hi in parts]
            if all(resolved):
                return _cartesian_join(resolved)
            return set()

    s = code[lo:hi]

    # Direct globals & variables
    if s in ("__dirname", "import.meta.dirname", "__dir__"):
        return {ectx.script_dir or ectx.cwd or "."}
    if s in ("__filename", "import.meta.filename", "__FILE__"):
        return {ectx.script_path} if ectx.script_path else set()
    if s == "$FindBin::Bin":
        return {ectx.script_dir or ectx.cwd or "."}
    if s in ("process.cwd()", "Deno.cwd()", "Dir.pwd", "Dir.getwd", "getcwd()", "Cwd::getcwd()"):
        return {ectx.cwd or "."}
    if s in ("os.homedir()", "homedir()", "Dir.home"):
        return {ectx.home}

    # Variable lookup
    v = _lookup_var(s, ectx, pos)
    if v:
        return v

    # Environment variable lookups across languages
    if "env" in s or "ENV" in s:
        m_env = _EVAL_ENV_RE.fullmatch(s)
        if m_env:
            key = next((g for k, g in enumerate(m_env.groups()) if g and k in (0, 2, 4, 6, 7, 9)), "")
            if key:
                return _lookup_env_var(key, ectx)

    # process.argv[N]
    if s.startswith("process.argv"):
        m_argv = _EVAL_ARGV_RE.fullmatch(s)
        if m_argv:
            ai = int(m_argv.group(1))
            if ai >= 2 and ai - 2 < len(ectx.argv):
                return {ectx.argv[ai - 2]}
            return set()

    # JS: new URL(rel, import.meta.url) [.pathname]
    if s.startswith("new ") and "URL" in s[:12]:
        m_url = _EVAL_NEW_URL_RE.match(s)
        if m_url:
            open_p = lo + m_url.end() - 1
            close_p = idx.close_of.get(open_p)
            if close_p is not None and (close_p == hi - 1 or code[close_p + 1 : hi].strip() == ".pathname"):
                uargs = idx.split_spans(open_p + 1, close_p, ",", max_parts=2)
                if len(uargs) == 2:
                    base_s = code[uargs[1][0] : uargs[1][1]].strip()
                    if base_s == "import.meta.url":
                        rels = _eval_span(uargs[0][0], uargs[0][1], ectx, pos=pos, depth=depth + 1)
                        base_dir = ectx.script_dir or ectx.cwd or "."
                        return {os.path.normpath(os.path.join(base_dir, r)) for r in rels}
                return set()

    # JS: Buffer.from(str, enc).toString()
    if s.startswith("Buffer.from"):
        m_buf = _EVAL_BUF_FROM_RE.match(s)
        if m_buf:
            open_p = lo + m_buf.end() - 1
            close_p = idx.close_of.get(open_p)
            if close_p is not None and _EVAL_TOSTRING_RE.fullmatch(code[close_p + 1 : hi]):
                bargs = idx.split_spans(open_p + 1, close_p, ",", max_parts=2)
                if bargs:
                    vals = _eval_span(bargs[0][0], bargs[0][1], ectx, pos=pos, depth=depth + 1)
                    encs = _eval_span(bargs[1][0], bargs[1][1], ectx, pos=pos, depth=depth + 1) if len(bargs) > 1 else {"utf8"}
                    out_b: set[str] = set()
                    for val in vals:
                        for enc in encs:
                            el = enc.lower()
                            try:
                                if el == "base64":
                                    dec = base64.b64decode(val.encode("ascii")).decode("utf-8", "ignore")
                                elif el == "hex":
                                    dec = bytes.fromhex(val.strip()).decode("utf-8", "ignore")
                                elif el in ("utf8", "utf-8", "ascii", "latin1"):
                                    dec = val
                                else:
                                    continue
                                if len(dec) <= _MAX_STR_LEN:
                                    out_b.add(dec)
                            except (ValueError, UnicodeError):
                                pass
                    return out_b

    # JS: [...].join(sep)
    if code[lo] == "[":
        close_b = idx.close_of.get(lo)
        if close_b is not None:
            tail = code[close_b + 1 : hi].strip()
            if tail.startswith(".join"):
                jm = _EVAL_JOIN_RE.match(tail)
                if jm:
                    j_open = code.find("(", close_b + 1, hi)
                    if j_open >= 0 and idx.close_of.get(j_open) == hi - 1:
                        sep_spans = idx.split_spans(j_open + 1, hi - 1, ",", max_parts=1)
                        seps = _eval_span(sep_spans[0][0], sep_spans[0][1], ectx, pos=pos, depth=depth + 1) if sep_spans else {","}
                        elem_spans = idx.split_spans(lo + 1, close_b, ",")
                        if elem_spans and len(elem_spans) <= 64 and seps:
                            elems = [_eval_span(e_lo, e_hi, ectx, pos=pos, depth=depth + 1) for e_lo, e_hi in elem_spans]
                            if all(elems):
                                out_j: set[str] = set()
                                for sp in seps:
                                    out_j |= _cartesian_join(elems, sp)
                                return out_j if len(out_j) <= _MAX_VALS else set()

    # Ruby: Pathname.new(a).join(b) / Pathname(a).join(b)
    if ectx.lang_family == "ruby" and s.startswith("Pathname"):
        m_pn = _EVAL_PATHNAME_RE.match(s)
        if m_pn:
            p_open = lo + m_pn.end() - 1
            p_close = idx.close_of.get(p_open)
            if p_close is not None:
                rest = code[p_close + 1 : hi].strip()
                if rest.startswith(".join"):
                    j_open = code.find("(", p_close + 1, hi)
                    if j_open >= 0 and idx.close_of.get(j_open) == hi - 1:
                        a_spans = idx.split_spans(p_open + 1, p_close, ",", max_parts=1)
                        b_spans = idx.split_spans(j_open + 1, hi - 1, ",")
                        if a_spans and b_spans:
                            items = [_eval_span(a_spans[0][0], a_spans[0][1], ectx, pos=pos, depth=depth + 1)]
                            items += [_eval_span(b_lo, b_hi, ectx, pos=pos, depth=depth + 1) for b_lo, b_hi in b_spans]
                            return _norm_join(items)

    # Function / method calls: callee(args) where close_of[open_p] == hi - 1
    if code[hi - 1] == ")":
        m_call = _EVAL_CALL_RE.match(s)
        if m_call:
            open_p = lo + m_call.end() - 1
            if idx.close_of.get(open_p) == hi - 1:
                callee = re.sub(r"\s+|\?", "", m_call.group(1))
                return _eval_call_expr(callee, open_p + 1, hi - 1, ectx, pos=pos, depth=depth + 1)

    return set()


def _eval_call_expr(callee: str, args_lo: int, args_hi: int, ectx: _EvalCtx, *, pos: int, depth: int) -> set[str]:
    idx = ectx.idx
    code = idx.code
    # Resolve canonical (mod, fn) if JS alias
    c_mod, c_fn = "", ""
    if "." in callee:
        recv, meth = callee.rsplit(".", 1)
        if recv.endswith(".posix"):
            recv = recv[:-6]
        if recv in ectx.path_mods:
            c_mod, c_fn = "path", meth
        elif recv in ectx.os_mods:
            c_mod, c_fn = "os", meth
        elif recv in ectx.url_mods:
            c_mod, c_fn = "url", meth
    elif callee in ectx.fn_alias:
        c_mod, c_fn = ectx.fn_alias[callee]

    # os.homedir() / homedir()
    if (c_mod == "os" and c_fn == "homedir") or callee == "homedir":
        return {ectx.home}

    # path.join / path.resolve / File.join / File::Spec->catfile
    if (c_mod == "path" and c_fn in ("join", "resolve")) or callee in ("File.join", "File::Spec->catfile"):
        arg_spans = idx.split_spans(args_lo, args_hi, ",")
        if not arg_spans or len(arg_spans) > 32:
            return set()
        items = [_eval_span(a_lo, a_hi, ectx, pos=pos, depth=depth) for a_lo, a_hi in arg_spans]
        resolve_cwd = (ectx.cwd or ".") if c_fn == "resolve" else ""
        return _norm_join(items, resolve_cwd=resolve_cwd)

    # path.dirname / File.dirname / dirname / File::Basename::dirname
    if (c_mod == "path" and c_fn == "dirname") or callee in ("File.dirname", "dirname", "File::Basename::dirname"):
        arg_spans = idx.split_spans(args_lo, args_hi, ",", max_parts=1)
        if not arg_spans:
            return set()
        vals = _eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=pos, depth=depth)
        return {os.path.dirname(v.rstrip("/") or "/") or "." for v in vals}

    # url.fileURLToPath / fileURLToPath
    if (c_mod == "url" and c_fn == "fileURLToPath") or callee == "fileURLToPath":
        arg_spans = idx.split_spans(args_lo, args_hi, ",", max_parts=1)
        if not arg_spans:
            return set()
        raw = code[arg_spans[0][0] : arg_spans[0][1]].strip()
        if raw == "import.meta.url":
            return {ectx.script_path} if ectx.script_path else set()
        vals = _eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=pos, depth=depth)
        return {v[7:] if v.startswith("file://") else v for v in vals}

    # Ruby: File.expand_path(path[, dir])
    if callee == "File.expand_path":
        arg_spans = idx.split_spans(args_lo, args_hi, ",", max_parts=2)
        if not arg_spans:
            return set()
        pvals = _eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=pos, depth=depth)
        if not pvals:
            return set()
        bases = (
            _eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=pos, depth=depth)
            if len(arg_spans) > 1
            else {ectx.cwd or "."}
        )
        out_r: set[str] = set()
        for pv in pvals:
            if pv == "~" or pv.startswith("~/"):
                out_r.add(os.path.normpath(ectx.home + pv[1:]))
            elif os.path.isabs(pv):
                out_r.add(os.path.normpath(pv))
            else:
                for bv in bases:
                    out_r.add(os.path.normpath(os.path.join(bv, pv)))
        return out_r if len(out_r) <= _MAX_VALS else set()

    # JS: String.fromCharCode(...)
    if callee == "String.fromCharCode":
        arg_spans = idx.split_spans(args_lo, args_hi, ",")
        if not arg_spans or len(arg_spans) > 256:
            return set()
        chars: list[str] = []
        for a_lo, a_hi in arg_spans:
            tok = code[a_lo:a_hi].strip()
            try:
                cp = int(tok, 0)
            except ValueError:
                return set()
            if not (0 <= cp <= 0x10FFFF):
                return set()
            chars.append(chr(cp))
        return {"".join(chars)}

    # JS: atob(b64)
    if callee == "atob":
        arg_spans = idx.split_spans(args_lo, args_hi, ",", max_parts=1)
        if not arg_spans:
            return set()
        vals = _eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=pos, depth=depth)
        out_a: set[str] = set()
        for v in vals:
            try:
                dec = base64.b64decode(v.encode("ascii")).decode("utf-8", "ignore")
                if len(dec) <= _MAX_STR_LEN:
                    out_a.add(dec)
            except (ValueError, UnicodeError):
                pass
        return out_a

    return set()


def _eval_js_template(lo: int, hi: int, ectx: _EvalCtx, *, pos: int, depth: int) -> set[str]:
    idx = ectx.idx
    code = idx.code
    parts: list[set[str]] = []
    cur = lo + 1
    end = hi - 1
    while cur < end:
        dollar = code.find("${", cur, end)
        if dollar < 0:
            lit = _unquote("`" + code[cur:end] + "`")
            if lit is None:
                return set()
            parts.append({lit})
            break
        if dollar > cur:
            lit = _unquote("`" + code[cur:dollar] + "`")
            if lit is None:
                return set()
            parts.append({lit})
        brace_open = dollar + 1
        brace_close = idx.close_of.get(brace_open)
        if brace_close is None or brace_close >= end:
            return set()
        vals = _eval_span(brace_open + 1, brace_close, ectx, pos=pos, depth=depth + 1)
        if not vals:
            return set()
        parts.append(vals)
        cur = brace_close + 1
    return _cartesian_join(parts) if parts else {""}


def _eval_str_list_span(lo: int, hi: int, ectx: _EvalCtx, *, pos: int = -1) -> list[str] | None:
    idx = ectx.idx
    code = idx.code
    lo, hi = _trim_span(code, lo, hi)
    if hi - lo >= 2 and ((code[lo] == "[" and idx.close_of.get(lo) == hi - 1) or (code[lo] == "(" and idx.close_of.get(lo) == hi - 1)):
        items = idx.split_spans(lo + 1, hi - 1, ",")
        if not items or len(items) > 64:
            return None
        out: list[str] = []
        for a_lo, a_hi in items:
            vals = _eval_span(a_lo, a_hi, ectx, pos=pos)
            if not vals:
                return None
            out.append(next(iter(sorted(vals))))
        return out
    return None


def _eval_str_expr(expr: str, env: dict[str, str], home: str, concat_op: str = "+") -> str | None:
    """Resolve a simple standalone string expression (backwards-compatible helper)."""
    idx = _CodeIndex.build(expr, "c")
    ectx = _EvalCtx(idx=idx, env={k: {v} for k, v in env.items()}, home=home, concat_op=concat_op)
    vals = _eval_span(0, len(expr), ectx)
    return next(iter(sorted(vals))) if vals else None


_JS_FS_READS = frozenset(("readFileSync", "readFile", "createReadStream", "readdirSync"))
_JS_FS_WRITES = frozenset(("writeFileSync", "writeFile", "appendFileSync", "appendFile", "createWriteStream"))
_JS_FS_COPY = frozenset(("copyFileSync", "copyFile", "cpSync", "cp", "renameSync", "rename"))
_JS_FS_LINK = frozenset(("symlinkSync", "symlink", "linkSync", "link"))
_JS_FS_DEL = frozenset(("rmSync", "rm", "rmdirSync", "rmdir", "unlinkSync", "unlink"))
_JS_FS_OPEN = frozenset(("openSync", "open"))
_JS_FS_UNCONDITIONAL = frozenset(
    ("readFileSync", "createReadStream", "readdirSync", "writeFileSync", "appendFileSync", "createWriteStream", "rmSync", "rmdirSync", "unlinkSync", "openSync")
)
_JS_CP_EXEC = frozenset(("execSync", "exec"))
_JS_CP_SPAWN = frozenset(("spawnSync", "spawn", "execFileSync", "execFile"))
_JS_CP_UNCONDITIONAL = frozenset(("execSync", "spawnSync", "execFileSync"))
_JS_BUN_METHODS = frozenset(("file", "write", "spawn", "spawnSync"))
_JS_DENO_READS = frozenset(("readTextFile", "readTextFileSync", "readFile", "readFileSync", "open", "openSync"))
_JS_DENO_WRITES = frozenset(("writeTextFile", "writeTextFileSync", "writeFile", "writeFileSync"))
_JS_DENO_DEL = frozenset(("remove", "removeSync"))
_JS_DENO_CMDS = frozenset(("Command", "run"))
_JS_ALL_FS = _JS_FS_READS | _JS_FS_WRITES | _JS_FS_COPY | _JS_FS_LINK | _JS_FS_DEL | _JS_FS_OPEN
_JS_ALL_CP = _JS_CP_EXEC | _JS_CP_SPAWN


def _canon_js_mod(raw: str) -> str:
    m = raw[5:] if raw.startswith("node:") else raw
    if m == "fs/promises":
        return "fsp"
    if m == "child_process":
        return "cp"
    if m in ("fs", "path", "os", "url", "process", "dotenv"):
        return m
    return ""


_JS_MOD_PAT = r"(?:node:)?(?:fs/promises|fs|child_process|os|path|url|process|dotenv)"
_JS_REQ_MOD_RE = re.compile(rf"(?:await\s+)?(?:require|import)\s*\(\s*['\"]({_JS_MOD_PAT})['\"]\s*\)")
_JS_IMPORT_KW_RE = re.compile(r"\bimport\b")
_JS_BIND_RE = re.compile(r"^([A-Za-z_$][\w$.]*)\s*\.bind\s*\(")
_JS_DOTTED_RE = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+")
_JS_BRACKET_RE = re.compile(r"^([A-Za-z_$][\w$.]*)\s*\[")
_JS_SIMPLE_IDENT_RE = re.compile(r"[A-Za-z_$]\w*")
_JS_ESM_SPEC_RE = re.compile(r"(?:type\s+)?([A-Za-z_$]\w*)(?:\s+as\s+([A-Za-z_$]\w*))?")


def _parse_js_destruct_entries(
    body: str,
    canon_mod: str,
    mod_alias: dict[str, str],
    fn_alias: dict[str, tuple[str, str]],
    *,
    depth: int = 0,
) -> None:
    """Parse ``{ readFileSync: r, promises: { readFile: rf } }`` destructuring bindings."""
    if depth > 6 or not body:
        return
    b_idx = _CodeIndex.build(body, "c")
    for lo, hi in b_idx.split_spans(0, len(body), ","):
        entry = body[lo:hi].strip()
        if not entry or entry.startswith("..."):
            continue
        # Strip default value ``= ...`` outside braces using existing index
        eq_parts = b_idx.split_spans(lo, hi, "=", max_parts=1)
        head = body[eq_parts[0][0] : eq_parts[0][1]].strip() if eq_parts else entry
        colon = head.find(":")
        if colon < 0:
            if _JS_SIMPLE_IDENT_RE.fullmatch(head):
                if canon_mod == "fs" and head == "promises":
                    mod_alias[head] = "fsp"
                elif canon_mod == "path" and head == "posix":
                    mod_alias[head] = "path"
                else:
                    fn_alias[head] = (canon_mod, head)
        else:
            orig = head[:colon].strip().strip("'\"")
            rhs = head[colon + 1 :].strip()
            if not _JS_SIMPLE_IDENT_RE.fullmatch(orig):
                continue
            if rhs.startswith("{") and rhs.endswith("}"):
                sub_mod = "fsp" if (canon_mod == "fs" and orig == "promises") else ("path" if (canon_mod == "path" and orig == "posix") else "")
                if sub_mod:
                    _parse_js_destruct_entries(rhs[1:-1], sub_mod, mod_alias, fn_alias, depth=depth + 1)
            elif _JS_SIMPLE_IDENT_RE.fullmatch(rhs):
                if canon_mod == "fs" and orig == "promises":
                    mod_alias[rhs] = "fsp"
                elif canon_mod == "path" and orig == "posix":
                    mod_alias[rhs] = "path"
                else:
                    fn_alias[rhs] = (canon_mod, orig)


def _parse_js_esm_named(
    body: str,
    canon_mod: str,
    mod_alias: dict[str, str],
    fn_alias: dict[str, tuple[str, str]],
) -> None:
    """Parse ``{ readFileSync as r, writeFileSync }`` ESM import specifiers."""
    for item in body.split(","):
        s = item.strip()
        if not s:
            continue
        m = _JS_ESM_SPEC_RE.fullmatch(s)
        if not m:
            continue
        orig, local = m.group(1), m.group(2) or m.group(1)
        if canon_mod == "fs" and orig == "promises":
            mod_alias[local] = "fsp"
        elif canon_mod == "path" and orig == "posix":
            mod_alias[local] = "path"
        else:
            fn_alias[local] = (canon_mod, orig)


_JS_IDENT_RE = re.compile(r"([A-Za-z_$]\w*)")
_JS_ARROW_RE = re.compile(r"\s*(?::[^=>\n;]{0,128})?=>")


def _scan_js_bindings(idx: _CodeIndex) -> tuple[list[tuple[str, int, int]], list[tuple[str, str]]]:
    """Linear-time scan of JS variable assignments and object destructuring from existing vars."""
    code = idx.code
    n = len(code)
    close_of = idx.close_of
    str_end = idx.str_end
    assigns: list[tuple[str, int, int]] = []
    destructs: list[tuple[str, str]] = []
    seen_eq: set[int] = set()

    def end_of_expr(start: int, stop_on_comma: bool) -> int:
        i = start
        steps = 0
        while i < n and steps < 256:
            se = str_end.get(i)
            if se is not None:
                i = se
                steps += 1
                continue
            ce = close_of.get(i)
            if ce is not None:
                i = ce + 1
                steps += 1
                continue
            ch = code[i]
            if ch in ";\n})]":
                break
            if stop_on_comma and ch == ",":
                break
            if ch == "=" and (i + 1 >= n or code[i + 1] not in "=>") and (i == start or code[i - 1] not in "=!<>"):
                break
            i += 1
            steps += 1
        return i

    # 1. const/let/var declarations (supports comma-separated declarators & multiline exprs)
    for m in re.finditer(r"\b(?:const|let|var)\s+", code):
        if idx.in_string(m.start()):
            continue
        pos = m.end()
        while pos < n:
            while pos < n and code[pos] in " \t\r\n":
                pos += 1
            if pos >= n or code[pos] in ";})":
                break
            if code[pos] == "{":
                cb = close_of.get(pos)
                if cb is None:
                    break
                body = code[pos + 1 : cb]
                pos = cb + 1
                while pos < n and code[pos] in " \t\r\n":
                    pos += 1
                if pos < n and code[pos] == "=" and (pos + 1 >= n or code[pos + 1] != "="):
                    seen_eq.add(pos)
                    pos += 1
                    r_end = end_of_expr(pos, stop_on_comma=True)
                    rhs_lo, rhs_hi = _trim_span(code, pos, r_end)
                    if rhs_lo < rhs_hi and rhs_hi - rhs_lo <= 256:
                        destructs.append((body, code[rhs_lo:rhs_hi]))
                    pos = r_end
                if pos < n and code[pos] == ",":
                    pos += 1
                    continue
                break
            im = _JS_IDENT_RE.match(code, pos)
            if not im:
                break
            name = im.group(1)
            pos = im.end()
            # Optional TypeScript type annotation (: Type) before =
            while pos < n and code[pos] in " \t":
                pos += 1
            if pos < n and code[pos] == ":":
                pos += 1
                t_steps = 0
                while pos < n and t_steps < 128:
                    ce = close_of.get(pos)
                    if ce is not None:
                        pos = ce + 1
                        t_steps += 1
                        continue
                    if code[pos] in "=;,\n":
                        break
                    pos += 1
                    t_steps += 1
            while pos < n and code[pos] in " \t":
                pos += 1
            if pos < n and code[pos] == "=" and (pos + 1 >= n or code[pos + 1] not in "=>"):
                seen_eq.add(pos)
                pos += 1
                r_end = end_of_expr(pos, stop_on_comma=True)
                rhs_lo, rhs_hi = _trim_span(code, pos, r_end)
                if rhs_lo < rhs_hi:
                    assigns.append((name, rhs_lo, rhs_hi))
                pos = r_end
            if pos < n and code[pos] == ",":
                pos += 1
                continue
            break

    # 2. Bare reassignments: ``name = expr`` (excluding ==, !=, <=, >=, =>, and seen declarators)
    for m in re.finditer(r"(?<![A-Za-z0-9_$.])([A-Za-z_$]\w*)\s*(?<![=!<>])=(?![=>])", code):
        eq_pos = m.end() - 1
        if eq_pos in seen_eq or idx.in_string(m.start()):
            continue
        name = m.group(1)
        if name in _JS_KEYWORDS or name in ("const", "let", "var"):
            continue
        rhs_start = m.end()
        r_end = end_of_expr(rhs_start, stop_on_comma=True)
        rhs_lo, rhs_hi = _trim_span(code, rhs_start, r_end)
        if rhs_lo < rhs_hi:
            assigns.append((name, rhs_lo, rhs_hi))

    return assigns, destructs


def _scan_js_imports(
    idx: _CodeIndex,
    act: ScriptActions,
    mod_alias: dict[str, str],
    fn_alias: dict[str, tuple[str, str]],
) -> None:
    """Strict O(N) scanner for JS/TS ESM imports and dynamic import() specifiers."""
    code = idx.code
    n = len(code)
    for m in _JS_IMPORT_KW_RE.finditer(code):
        if idx.in_string(m.start()):
            continue
        pos = m.end()
        while pos < n and code[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            break
        ch = code[pos]
        if ch == "(":
            cl = idx.close_of.get(pos)
            if cl is not None:
                a_lo, a_hi = _trim_span(code, pos + 1, cl)
                if a_lo < a_hi and idx.str_end.get(a_lo) == a_hi:
                    spec = _unquote(code[a_lo:a_hi])
                    if spec and spec.startswith("."):
                        act.imports.append(spec)
                    elif spec == "dotenv/config":
                        act.paths.append((".env", "read"))
            continue
        if ch in "'\"":
            se = idx.str_end.get(pos)
            if se is not None:
                spec = _unquote(code[pos:se])
                if spec and spec.startswith("."):
                    act.imports.append(spec)
                elif spec == "dotenv/config":
                    act.paths.append((".env", "read"))
            continue
        # Optional TS ``import type ...`` (not ``import type from '...'``)
        if code.startswith("type", pos) and pos + 4 < n and code[pos + 4] in " \t\r\n{*":
            probe = pos + 4
            while probe < n and code[probe] in " \t\r\n":
                probe += 1
            if probe < n and not (code.startswith("from", probe) and (probe + 4 >= n or not (code[probe + 4].isalnum() or code[probe + 4] in "_$"))):
                pos = probe
        default_name = ""
        ns_name = ""
        named_body = ""
        if code[pos] == "*":
            pos += 1
            while pos < n and code[pos] in " \t\r\n":
                pos += 1
            if not (code.startswith("as", pos) and pos + 2 < n and code[pos + 2] in " \t\r\n"):
                continue
            pos += 2
            while pos < n and code[pos] in " \t\r\n":
                pos += 1
            im = _JS_IDENT_RE.match(code, pos)
            if not im:
                continue
            ns_name = im.group(1)
            pos = im.end()
        elif code[pos] == "{":
            cb = idx.close_of.get(pos)
            if cb is None:
                continue
            named_body = code[pos + 1 : cb]
            pos = cb + 1
        else:
            im = _JS_IDENT_RE.match(code, pos)
            if not im or im.group(1) == "from":
                continue
            default_name = im.group(1)
            pos = im.end()
            while pos < n and code[pos] in " \t\r\n":
                pos += 1
            if pos < n and code[pos] == ",":
                pos += 1
                while pos < n and code[pos] in " \t\r\n":
                    pos += 1
                if pos < n and code[pos] == "{":
                    cb = idx.close_of.get(pos)
                    if cb is None:
                        continue
                    named_body = code[pos + 1 : cb]
                    pos = cb + 1
                elif pos < n and code[pos] == "*":
                    pos += 1
                    while pos < n and code[pos] in " \t\r\n":
                        pos += 1
                    if not (code.startswith("as", pos) and pos + 2 < n and code[pos + 2] in " \t\r\n"):
                        continue
                    pos += 2
                    while pos < n and code[pos] in " \t\r\n":
                        pos += 1
                    nm = _JS_IDENT_RE.match(code, pos)
                    if not nm:
                        continue
                    ns_name = nm.group(1)
                    pos = nm.end()
                else:
                    continue
        while pos < n and code[pos] in " \t\r\n":
            pos += 1
        if not (code.startswith("from", pos) and pos + 4 < n and not (code[pos + 4].isalnum() or code[pos + 4] in "_$")):
            continue
        pos += 4
        while pos < n and code[pos] in " \t\r\n":
            pos += 1
        if pos >= n or code[pos] not in "'\"":
            continue
        se = idx.str_end.get(pos)
        if se is None:
            continue
        spec = _unquote(code[pos:se])
        if not spec:
            continue
        if spec.startswith("."):
            act.imports.append(spec)
        else:
            cm = _canon_js_mod(spec)
            if cm:
                if default_name:
                    mod_alias[default_name] = cm
                if ns_name:
                    mod_alias[ns_name] = cm
                if named_body:
                    _parse_js_esm_named(named_body, cm, mod_alias, fn_alias)


def _scan_js_functions(idx: _CodeIndex) -> list[tuple[str, list[str], int, int]]:
    """Find named JS functions and arrow functions as (name, param_names, body_lo, body_hi)."""
    code = idx.code
    close_of = idx.close_of
    out: list[tuple[str, list[str], int, int]] = []

    def parse_params(raw: str) -> list[str]:
        ps: list[str] = []
        for item in raw.split(","):
            pm = _JS_IDENT_RE.match(item.lstrip())
            if pm:
                ps.append(pm.group(1))
        return ps

    # function name(p1, p2) { ... }
    for m in re.finditer(r"\bfunction\s+([A-Za-z_$]\w*)\s*\(", code):
        if idx.in_string(m.start()):
            continue
        po = m.end() - 1
        pc = close_of.get(po)
        if pc is None:
            continue
        params = parse_params(code[po + 1 : pc])
        if not params:
            continue
        i = pc + 1
        while i < len(code) and code[i] in " \t\r\n":
            i += 1
        # Optional TS return type
        if i < len(code) and code[i] == ":":
            t_steps = 0
            while i < len(code) and code[i] not in "{\n;" and t_steps < 128:
                i += 1
                t_steps += 1
        if i < len(code) and code[i] == "{" and i in close_of:
            out.append((m.group(1), params, i + 1, close_of[i]))

    # const/let/var name = (p1, p2) => ...  OR  const name = p1 => ...
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=\s*(?:async\s+)?(?:\(|([A-Za-z_$]\w*)\s*=>)", code):
        if idx.in_string(m.start()):
            continue
        fname = m.group(1)
        if m.group(2):
            params = [m.group(2)]
            body_start = m.end()
        else:
            po = m.end() - 1
            pc = close_of.get(po)
            if pc is None:
                continue
            params = parse_params(code[po + 1 : pc])
            if not params:
                continue
            arrow = _JS_ARROW_RE.match(code, pc + 1)
            if not arrow:
                continue
            body_start = arrow.end()
        i = body_start
        while i < len(code) and code[i] in " \t\r\n":
            i += 1
        if i < len(code) and code[i] == "{" and i in close_of:
            out.append((fname, params, i + 1, close_of[i]))
        elif i < len(code):
            j = i
            steps = 0
            while j < len(code) and steps < 128:
                se = idx.str_end.get(j)
                if se is not None:
                    j = se
                    steps += 1
                    continue
                ce = close_of.get(j)
                if ce is not None:
                    j = ce + 1
                    steps += 1
                    continue
                if code[j] in ";\n})":
                    break
                j += 1
                steps += 1
            if j > i:
                out.append((fname, params, i, j))
    return out


def _extract_js_actions(
    text: str,
    home: str,
    lang: str,
    *,
    script_path: str = "",
    cwd: str = "",
    args: Sequence[str] = (),
    env_vars: dict[str, str] | None = None,
) -> ScriptActions:
    act = ScriptActions()
    code = _strip_comments(text, "c")
    # Normalize inline require('fs').foo / require('fs')['foo'] / require('node:fs/promises').readFile
    code = re.sub(
        r"""\brequire\s*\(\s*['"](?:node:)?(fs/promises|fs|child_process|os|path|url|process|dotenv)['"]\s*\)(?=\s*(?:\?\.|\.|\[))""",
        lambda m: "fsp" if m.group(1) == "fs/promises" else m.group(1),
        code,
    )

    idx = _CodeIndex.build(code, "c")

    # Local relative require('./...') via pre-indexed calls
    for callee, o_idx, c_idx in idx.calls:
        if callee == "require":
            a_lo, a_hi = _trim_span(code, o_idx + 1, c_idx)
            if a_lo < a_hi and idx.str_end.get(a_lo) == a_hi:
                spec = _unquote(code[a_lo:a_hi])
                if spec and spec.startswith("."):
                    act.imports.append(spec)
                elif spec == "dotenv/config":
                    act.paths.append((".env", "read"))

    has_fs = bool(re.search(r"""['"](?:node:)?fs(?:/promises)?['"]|\b(?:fs|fsp)\.""", code))
    has_cp = bool(re.search(r"""['"](?:node:)?child_process['"]|\bchild_process\.""", code))

    mod_alias: dict[str, str] = {
        "fs": "fs",
        "child_process": "cp",
        "path": "path",
        "os": "os",
        "url": "url",
        "Bun": "Bun",
        "Deno": "Deno",
        "process": "process",
        "globalThis.process": "process",
        "global.process": "process",
    }
    if re.search(r"""['"]dotenv['"]""", text):
        mod_alias["dotenv"] = "dotenv"
    if has_fs:
        mod_alias.update({"fsp": "fsp", "fsPromises": "fsp"})
    if has_cp:
        mod_alias.update({"cp": "cp", "childProcess": "cp"})
    fn_alias: dict[str, tuple[str, str]] = {}

    # ESM imports and dynamic import() in strict O(N)
    _scan_js_imports(idx, act, mod_alias, fn_alias)

    assigns, destructs = _scan_js_bindings(idx)
    # Extract CommonJS require(...) / dynamic import(...) module & destructured bindings in O(N)
    for d_body, rhs_s in destructs:
        inner = rhs_s[1:-1].strip() if rhs_s.startswith("(") and rhs_s.endswith(")") else rhs_s
        rm = _JS_REQ_MOD_RE.fullmatch(inner)
        if rm:
            cm = _canon_js_mod(rm.group(1))
            if cm:
                _parse_js_destruct_entries(d_body, cm, mod_alias, fn_alias)
    for name, r_lo, r_hi in assigns:
        if r_hi - r_lo <= 128:
            rhs_s = code[r_lo:r_hi].strip()
            inner = rhs_s[1:-1].strip() if rhs_s.startswith("(") and rhs_s.endswith(")") else rhs_s
            rm = _JS_REQ_MOD_RE.fullmatch(inner)
            if rm:
                cm = _canon_js_mod(rm.group(1))
                if cm:
                    mod_alias[name] = cm

    env: dict[str, set[str]] = {}
    script_dir = os.path.dirname(script_path) if script_path else ""
    ectx = _EvalCtx(
        idx=idx,
        env=env,
        home=home,
        script_path=script_path,
        script_dir=script_dir,
        cwd=cwd,
        argv=tuple(args),
        env_vars=dict(env_vars) if env_vars else {},
        concat_op="+",
        lang_family="js",
    )

    def sync_ectx_aliases() -> None:
        ectx.path_mods = frozenset(k for k, v in mod_alias.items() if v == "path")
        ectx.os_mods = frozenset(k for k, v in mod_alias.items() if v == "os")
        ectx.url_mods = frozenset(k for k, v in mod_alias.items() if v == "url")
        ectx.fn_alias = fn_alias

    # Fixpoint propagation of module aliases, function aliases, and constant strings (up to 4 passes)
    for _ in range(4):
        changed = False
        sync_ectx_aliases()
        for d_body, rhs_s in destructs:
            cm = mod_alias.get(rhs_s, "")
            if not cm and rhs_s.endswith(".promises") and mod_alias.get(rhs_s[:-9]) == "fs":
                cm = "fsp"
            elif not cm and rhs_s.endswith(".posix") and mod_alias.get(rhs_s[:-6]) == "path":
                cm = "path"
            if cm:
                before = len(mod_alias) + len(fn_alias)
                _parse_js_destruct_entries(d_body, cm, mod_alias, fn_alias)
                if len(mod_alias) + len(fn_alias) != before:
                    changed = True

        for name, r_lo, r_hi in assigns:
            if r_hi - r_lo <= 256:
                rhs_s = code[r_lo:r_hi].strip()
                # Strip trailing .bind(...)
                if ".bind" in rhs_s:
                    bind_m = _JS_BIND_RE.match(rhs_s)
                    if bind_m:
                        rhs_s = bind_m.group(1)
                # Direct module or function alias copy
                if rhs_s in mod_alias:
                    if mod_alias.get(name) != mod_alias[rhs_s]:
                        mod_alias[name] = mod_alias[rhs_s]
                        changed = True
                    continue
                if rhs_s in fn_alias:
                    if fn_alias.get(name) != fn_alias[rhs_s]:
                        fn_alias[name] = fn_alias[rhs_s]
                        changed = True
                    continue
                # Dotted property alias: fs.readFileSync, fs.promises.readFile, path.join, Bun.file
                if "." in rhs_s and _JS_DOTTED_RE.fullmatch(rhs_s):
                    recv, prop = rhs_s.rsplit(".", 1)
                    if recv in mod_alias:
                        cm = mod_alias[recv]
                        if cm == "fs" and prop == "promises":
                            if mod_alias.get(name) != "fsp":
                                mod_alias[name] = "fsp"
                                changed = True
                        elif cm == "path" and prop == "posix":
                            if mod_alias.get(name) != "path":
                                mod_alias[name] = "path"
                                changed = True
                        elif fn_alias.get(name) != (cm, prop):
                            fn_alias[name] = (cm, prop)
                            changed = True
                        continue
                    if recv.endswith(".promises") and mod_alias.get(recv[:-9]) == "fs":
                        if fn_alias.get(name) != ("fsp", prop):
                            fn_alias[name] = ("fsp", prop)
                            changed = True
                        continue
                    if recv.endswith(".posix") and mod_alias.get(recv[:-6]) == "path":
                        if fn_alias.get(name) != ("path", prop):
                            fn_alias[name] = ("path", prop)
                            changed = True
                        continue
                # Bracketed property alias: fs['readFileSync'] or fs[k]
                if "[" in rhs_s:
                    bm = _JS_BRACKET_RE.match(rhs_s)
                    if bm:
                        b_open = r_lo + bm.end() - 1
                        b_close = idx.close_of.get(b_open)
                        if b_close is not None and b_close == r_hi - 1:
                            recv = bm.group(1)
                            cm = mod_alias.get(recv, "")
                            if not cm and recv.endswith(".promises") and mod_alias.get(recv[:-9]) == "fs":
                                cm = "fsp"
                            if cm:
                                props = _eval_span(b_open + 1, b_close, ectx, pos=r_lo)
                                if len(props) == 1:
                                    prop = next(iter(props))
                                    if fn_alias.get(name) != (cm, prop):
                                        fn_alias[name] = (cm, prop)
                                        changed = True
                                    continue

            # Constant string expression
            vals = _eval_span(r_lo, r_hi, ectx, pos=r_lo)
            if vals:
                cur = env.get(name, set())
                merged = cur | vals
                if len(merged) <= _MAX_VALS and merged != cur:
                    env[name] = merged
                    changed = True
        if not changed:
            break

    sync_ectx_aliases()

    # Bind constant arguments passed to local JS wrapper functions (strictly scoped to each function body)
    js_funcs = _scan_js_functions(idx)
    if js_funcs:
        funcs_by_name: dict[str, list[tuple[list[str], int, int]]] = {}
        for fn_name, params, b_lo, b_hi in js_funcs:
            funcs_by_name.setdefault(fn_name, []).append((params, b_lo, b_hi))
        scoped_map: dict[tuple[int, int], dict[str, set[str]]] = {}
        for callee, o_idx, c_idx in idx.calls:
            defs = funcs_by_name.get(callee)
            if not defs:
                continue
            call_args = idx.split_spans(o_idx + 1, c_idx, ",", max_parts=4)
            for params, b_lo, b_hi in defs:
                senv = scoped_map.setdefault((b_lo, b_hi), {})
                for k, p_name in enumerate(params):
                    if k < len(call_args):
                        vals = _eval_span(call_args[k][0], call_args[k][1], ectx, pos=o_idx)
                        if vals:
                            cur = senv.get(p_name, set())
                            merged = cur | vals
                            if len(merged) <= _MAX_VALS:
                                senv[p_name] = merged
        ectx.scoped_env = [(lo, hi, senv) for (lo, hi), senv in scoped_map.items() if senv]

    def resolve_js_call(callee: str) -> tuple[str, str]:
        """Map a call target to canonical (module, method), or ('', '') if irrelevant."""
        if "." not in callee:
            if callee in fn_alias:
                return fn_alias[callee]
            if callee in _JS_FS_UNCONDITIONAL or (has_fs and callee in _JS_ALL_FS):
                return "fs", callee
            if callee in _JS_CP_UNCONDITIONAL or (has_cp and callee in _JS_ALL_CP):
                return "cp", callee
            return "", ""
        recv, method = callee.rsplit(".", 1)
        cm = mod_alias.get(recv, "")
        if not cm and recv.endswith(".promises") and mod_alias.get(recv[:-9]) == "fs":
            cm = "fsp"
        if cm:
            return cm, method
        if method == "loadEnvFile":
            return "process", method
        if method in _JS_FS_UNCONDITIONAL:
            return "fs", method
        if method in _JS_CP_UNCONDITIONAL:
            return "cp", method
        return "", ""

    def env_file_paths(cm: str, arg_spans: list[tuple[int, int]], open_idx: int) -> set[str]:
        """The files that process.loadEnvFile(path) or dotenv.config({ path }) reads; both default to .env."""
        if not arg_spans:
            return {".env"}
        lo, hi = _trim_span(code, *arg_spans[0])
        if cm == "dotenv":
            if code[lo] != "{" or idx.close_of.get(lo) != hi - 1:
                return set()
            for e_lo, e_hi in idx.split_spans(lo + 1, hi - 1, ","):
                e_lo, e_hi = _trim_span(code, e_lo, e_hi)
                m_path = re.compile(r"""(['"]?)path\1\s*(?::|$)""").match(code, e_lo, e_hi)
                if m_path:
                    lo, hi = (m_path.end(), e_hi) if m_path.end() < e_hi else (e_lo, e_hi)
                    break
            else:
                return {".env"}
        found = _eval_span(lo, hi, ectx, pos=open_idx)
        return found or set(_eval_str_list_span(*_trim_span(code, lo, hi), ectx, pos=open_idx) or ())

    def inspect_call_args(cm: str, method: str, arg_spans: list[tuple[int, int]], open_idx: int, close_idx: int) -> None:
        if (cm, method) in (("process", "loadEnvFile"), ("dotenv", "config"), ("dotenv", "configDotenv")):
            act.paths += [(p, "read") for p in sorted(env_file_paths(cm, arg_spans, open_idx))]
            return
        if not arg_spans:
            return
        if cm in ("fs", "fsp"):
            if method not in _JS_ALL_FS:
                return
            a0s = _eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)
            if method in _JS_FS_READS:
                for p in sorted(a0s):
                    act.paths.append((p, "read"))
                return
            if method in _JS_FS_OPEN:
                modes = _eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=open_idx) if len(arg_spans) > 1 else {"r"}
                is_w = any(any(c in md for c in "wa+") for md in modes)
                for p in sorted(a0s):
                    act.paths.append((p, "write" if is_w else "read"))
                return
            if method in _JS_FS_WRITES:
                for p in sorted(a0s):
                    act.paths.append((p, "write"))
                return
            if method in _JS_FS_COPY:
                for p in sorted(a0s):
                    act.paths.append((p, "read"))
                if len(arg_spans) > 1:
                    for p in sorted(_eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=open_idx)):
                        act.paths.append((p, "write"))
                return
            if method in _JS_FS_LINK:
                for p in sorted(a0s):
                    act.paths.append((p, "write"))
                if len(arg_spans) > 1:
                    for p in sorted(_eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=open_idx)):
                        act.paths.append((p, "write"))
                return
            if method in _JS_FS_DEL:
                for p in sorted(a0s):
                    act.paths.append((p, "delete"))
                    if method in ("rmSync", "rm", "rmdirSync", "rmdir"):
                        act.destructive_rm.append(p)
                return
        elif cm == "cp":
            if method not in _JS_ALL_CP:
                return
            a0s = _eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)
            if method in _JS_CP_EXEC:
                for cmd in sorted(a0s):
                    act.shell_cmds.append(cmd)
                return
            if method in _JS_CP_SPAWN:
                argv_tail = _eval_str_list_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=open_idx) if len(arg_spans) > 1 else None
                opts_lo = arg_spans[-1][0] if len(arg_spans) > 1 else open_idx
                opts_hi = arg_spans[-1][1] if len(arg_spans) > 1 else close_idx
                has_shell_true = (opts_hi - opts_lo <= 1024) and bool(re.search(r"\bshell\s*:\s*true\b", code[opts_lo:opts_hi]))
                for prog in sorted(a0s):
                    if argv_tail is not None:
                        act.argv_cmds.append([prog, *argv_tail])
                    elif has_shell_true:
                        act.shell_cmds.append(prog)
                    else:
                        act.argv_cmds.append([prog])
                return
        elif cm == "Bun":
            if method not in _JS_BUN_METHODS:
                return
            if method == "file":
                for p in sorted(_eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)):
                    act.paths.append((p, "read"))
            elif method == "write":
                for p in sorted(_eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)):
                    act.paths.append((p, "write"))
            elif method in ("spawn", "spawnSync"):
                argv = _eval_str_list_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)
                if not argv and arg_spans[0][1] - arg_spans[0][0] <= 2048:
                    m_cmd = re.search(r"\bcmd\s*:\s*\[", code[arg_spans[0][0] : arg_spans[0][1]])
                    if m_cmd:
                        bo = arg_spans[0][0] + m_cmd.end() - 1
                        bc = idx.close_of.get(bo)
                        if bc is not None:
                            argv = _eval_str_list_span(bo, bc + 1, ectx, pos=open_idx)
                if argv:
                    act.argv_cmds.append(argv)
        elif cm == "Deno":
            if method in _JS_DENO_READS:
                for p in sorted(_eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)):
                    act.paths.append((p, "read"))
            elif method in _JS_DENO_WRITES:
                for p in sorted(_eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)):
                    act.paths.append((p, "write"))
            elif method in _JS_DENO_DEL:
                for p in sorted(_eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)):
                    act.paths.append((p, "delete"))
                    act.destructive_rm.append(p)
            elif method == "Command":
                argv_tail = None
                if len(arg_spans) > 1 and arg_spans[1][1] - arg_spans[1][0] <= 2048:
                    m_args = re.search(r"\bargs\s*:\s*\[", code[arg_spans[1][0] : arg_spans[1][1]])
                    if m_args:
                        bo = arg_spans[1][0] + m_args.end() - 1
                        bc = idx.close_of.get(bo)
                        if bc is not None:
                            argv_tail = _eval_str_list_span(bo, bc + 1, ectx, pos=open_idx)
                for prog in sorted(_eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=open_idx)):
                    act.argv_cmds.append([prog, *(argv_tail or [])])
            elif method == "run" and arg_spans[0][1] - arg_spans[0][0] <= 2048:
                m_cmd = re.search(r"\bcmd\s*:\s*\[", code[arg_spans[0][0] : arg_spans[0][1]])
                if m_cmd:
                    bo = arg_spans[0][0] + m_cmd.end() - 1
                    bc = idx.close_of.get(bo)
                    if bc is not None:
                        argv = _eval_str_list_span(bo, bc + 1, ectx, pos=open_idx)
                        if argv:
                            act.argv_cmds.append(argv)

    def inspect_call(cm: str, method: str, open_idx: int, close_idx: int) -> None:
        if cm in ("fs", "fsp") and method not in _JS_ALL_FS:
            return
        if cm == "cp" and method not in _JS_ALL_CP:
            return
        if cm == "Bun" and method not in _JS_BUN_METHODS:
            return
        if cm == "Deno" and method not in (_JS_DENO_READS | _JS_DENO_WRITES | _JS_DENO_DEL | _JS_DENO_CMDS):
            return
        arg_spans = idx.split_spans(open_idx + 1, close_idx, ",", max_parts=3)
        inspect_call_args(cm, method, arg_spans, open_idx, close_idx)

    for callee, open_idx, close_idx in idx.calls:
        if callee.endswith(".call") and len(callee) > 5:
            cm, method = resolve_js_call(callee[:-5])
            if cm:
                all_args = idx.split_spans(open_idx + 1, close_idx, ",", max_parts=4)
                inspect_call_args(cm, method, all_args[1:], open_idx, close_idx)
                continue
        elif callee.endswith(".apply") and len(callee) > 6:
            if callee == "Reflect.apply":
                all_args = idx.split_spans(open_idx + 1, close_idx, ",", max_parts=3)
                if len(all_args) >= 3 and all_args[0][1] - all_args[0][0] <= 128:
                    cm, method = resolve_js_call(re.sub(r"\s+", "", code[all_args[0][0] : all_args[0][1]]))
                    a_lo, a_hi = all_args[2]
                    if cm and code[a_lo] == "[" and idx.close_of.get(a_lo) == a_hi - 1:
                        inspect_call_args(cm, method, idx.split_spans(a_lo + 1, a_hi - 1, ",", max_parts=3), open_idx, close_idx)
                        continue
            else:
                cm, method = resolve_js_call(callee[:-6])
                if cm:
                    all_args = idx.split_spans(open_idx + 1, close_idx, ",", max_parts=2)
                    if len(all_args) >= 2:
                        a_lo, a_hi = all_args[1]
                        if code[a_lo] == "[" and idx.close_of.get(a_lo) == a_hi - 1:
                            inspect_call_args(cm, method, idx.split_spans(a_lo + 1, a_hi - 1, ",", max_parts=3), open_idx, close_idx)
                    continue
        cm, method = resolve_js_call(callee)
        if cm:
            inspect_call(cm, method, open_idx, close_idx)

    for base, k_lo, k_hi, open_idx, close_idx in idx.bracket_calls:
        cm = mod_alias.get(base, "")
        if not cm and base.endswith(".promises") and mod_alias.get(base[:-9]) == "fs":
            cm = "fsp"
        if not cm:
            continue
        for method in sorted(_eval_span(k_lo, k_hi, ectx, pos=open_idx)):
            inspect_call(cm, method, open_idx, close_idx)

    # Bun.$`...` and zx $`...` using pre-indexed template spans
    tpl_pat = r"(?:Bun\.\$|\$)(?=`)" if lang == "zx" else r"Bun\.\$(?=`)"
    for m in re.finditer(tpl_pat, code):
        if idx.in_string(m.start()):
            continue
        bt = m.end()
        bt_end = idx.str_end.get(bt)
        if bt_end is not None and bt_end >= bt + 2 and code[bt_end - 1] == "`":
            act.shell_cmds.append(code[bt + 1 : bt_end - 1])
    return act


def _extract_backtick_cmds(idx: _CodeIndex) -> list[str]:
    """Extract backtick-delimited commands outside single/double-quoted strings in O(S) from the index."""
    code = idx.code
    return [code[s + 1 : e - 1] for s, e in idx.str_end.items() if code[s] == "`" and e - s >= 2]


def _extract_delimited_exec(idx: _CodeIndex, prefix: str) -> list[str]:
    """Extract Ruby %x(...) / Perl qx(...) delimited command strings in strict O(N)."""
    code = idx.code
    cmds: list[str] = []
    dead_close: set[str] = set()
    for m in re.finditer(rf"(?<![A-Za-z0-9_]){re.escape(prefix)}\s*([^\sA-Za-z0-9_])", code):
        if idx.in_string(m.start()):
            continue
        op = m.group(1)
        pos = m.end() - 1
        if op in ("(", "[", "{"):
            close = idx.close_of.get(pos)
            if close is not None:
                cmds.append(code[pos + 1 : close])
        else:
            close_ch = ">" if op == "<" else op
            if close_ch in dead_close:
                continue
            end = code.find(close_ch, pos + 1)
            if end > pos:
                cmds.append(code[pos + 1 : end])
            else:
                dead_close.add(close_ch)
    return cmds


_RUBY_READS = frozenset(("File.read", "File.readlines", "File.binread", "File.foreach", "IO.read", "IO.readlines", "IO.binread", "IO.foreach"))
_RUBY_WRITES = frozenset(("File.write", "File.binwrite", "IO.write"))
_RUBY_DELS = frozenset(("File.delete", "File.unlink", "FileUtils.rm", "FileUtils.rm_rf", "FileUtils.rm_r"))
_RUBY_LINKS = frozenset(("File.symlink", "File.link"))
_RUBY_EXECS = frozenset(("system", "Kernel.system", "exec", "Kernel.exec", "spawn", "IO.popen", "Open3.capture2", "Open3.capture3", "Open3.popen3"))
_RUBY_RELEVANT = _RUBY_READS | _RUBY_WRITES | _RUBY_DELS | _RUBY_LINKS | _RUBY_EXECS | frozenset(("File.open",))


def _extract_ruby_actions(
    text: str,
    home: str,
    *,
    script_path: str = "",
    cwd: str = "",
    args: Sequence[str] = (),
    env_vars: dict[str, str] | None = None,
) -> ScriptActions:
    act = ScriptActions()
    code = _strip_comments(text, "hash")
    idx = _CodeIndex.build(code, "hash")
    env: dict[str, set[str]] = {}
    ectx = _EvalCtx(
        idx=idx,
        env=env,
        home=home,
        script_path=script_path,
        script_dir=os.path.dirname(script_path) if script_path else "",
        cwd=cwd,
        argv=tuple(args),
        env_vars=dict(env_vars) if env_vars else {},
        concat_op="+",
        lang_family="ruby",
    )
    assign_spans: list[tuple[str, int, int]] = []
    for m in re.finditer(r"(?m)^[ \t]*([a-z_]\w*)[ \t]*(?<![=!<>])=(?![=>~])([^\n;]+)", code):
        if not idx.in_string(m.start()):
            assign_spans.append((m.group(1), m.start(2), m.end(2)))
    for _ in range(3):
        changed = False
        for name, lo, hi in assign_spans:
            vals = _eval_span(lo, hi, ectx, pos=lo)
            if vals:
                cur = env.get(name, set())
                merged = cur | vals
                if len(merged) <= _MAX_VALS and merged != cur:
                    env[name] = merged
                    changed = True
        if not changed:
            break

    act.shell_cmds.extend(_extract_backtick_cmds(idx))
    act.shell_cmds.extend(_extract_delimited_exec(idx, "%x"))

    for m in re.finditer(r"""\brequire_relative(?:\s*\(\s*|\s+)(['"])([^'"]+)\1""", code):
        if not idx.in_string(m.start()):
            act.imports.append(m.group(2))

    # Parenthesized calls (linear-time index, skip irrelevant callees before splitting)
    for callee, o_idx, c_idx in idx.calls:
        if callee not in _RUBY_RELEVANT:
            continue
        arg_spans = idx.split_spans(o_idx + 1, c_idx, ",", max_parts=8 if callee in _RUBY_EXECS else 3)
        if not arg_spans:
            continue
        a0s = _eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=o_idx)
        if callee in _RUBY_READS:
            for p in sorted(a0s):
                act.paths.append((p, "read"))
        elif callee == "File.open":
            modes = _eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=o_idx) if len(arg_spans) > 1 else {"r"}
            is_w = any(any(c in md for c in "wa+") for md in modes)
            for p in sorted(a0s):
                act.paths.append((p, "write" if is_w else "read"))
        elif callee in _RUBY_WRITES:
            for p in sorted(a0s):
                act.paths.append((p, "write"))
        elif callee in _RUBY_DELS:
            for p in sorted(a0s):
                act.paths.append((p, "delete"))
                if callee in ("FileUtils.rm_rf", "FileUtils.rm_r"):
                    act.destructive_rm.append(p)
        elif callee in _RUBY_LINKS:
            for a_lo, a_hi in arg_spans[:2]:
                for v in sorted(_eval_span(a_lo, a_hi, ectx, pos=o_idx)):
                    act.paths.append((v, "write"))
        elif callee in _RUBY_EXECS:
            if len(arg_spans) == 1:
                for v in sorted(a0s):
                    act.shell_cmds.append(v)
            else:
                resolved: list[str] = []
                for a_lo, a_hi in arg_spans:
                    vs = _eval_span(a_lo, a_hi, ectx, pos=o_idx)
                    if vs:
                        resolved.append(next(iter(sorted(vs))))
                if resolved:
                    act.argv_cmds.append(resolved)

    # Space-separated Ruby calls without parens: system 'cat .env', File.read '.env', File.read f
    for m in re.finditer(r"""\b(File\.read|IO\.read|File\.write|system|exec|IO\.popen)[ \t]+([^\n;]+)""", code):
        if idx.in_string(m.start()):
            continue
        fn = m.group(1)
        rhs_lo, rhs_hi = m.start(2), m.end(2)
        if code[rhs_lo:rhs_hi].lstrip().startswith("("):
            continue  # already handled by idx.calls
        vals = _eval_span(rhs_lo, rhs_hi, ectx, pos=m.start())
        for val in sorted(vals):
            if fn in ("File.read", "IO.read"):
                act.paths.append((val, "read"))
            elif fn == "File.write":
                act.paths.append((val, "write"))
            else:
                act.shell_cmds.append(val)
    return act


_PERL_RELEVANT = frozenset(("open", "sysopen", "system", "exec", "unlink", "rmtree", "remove_tree", "symlink", "link", "do", "require"))


def _extract_perl_actions(
    text: str,
    home: str,
    *,
    script_path: str = "",
    cwd: str = "",
    args: Sequence[str] = (),
    env_vars: dict[str, str] | None = None,
) -> ScriptActions:
    act = ScriptActions()
    code = _strip_comments(text, "hash")
    idx = _CodeIndex.build(code, "hash")
    env: dict[str, set[str]] = {}
    ectx = _EvalCtx(
        idx=idx,
        env=env,
        home=home,
        script_path=script_path,
        script_dir=os.path.dirname(script_path) if script_path else "",
        cwd=cwd,
        argv=tuple(args),
        env_vars=dict(env_vars) if env_vars else {},
        concat_op=".",
        lang_family="perl",
    )
    assign_spans: list[tuple[str, int, int]] = []
    for m in re.finditer(r"(?:my[ \t]+)?(\$[A-Za-z_]\w*)[ \t]*(?<![=!<>])=(?![=>~])([^;\n]+)", code):
        if not idx.in_string(m.start()):
            assign_spans.append((m.group(1), m.start(2), m.end(2)))
    for _ in range(3):
        changed = False
        for key, lo, hi in assign_spans:
            vals = _eval_span(lo, hi, ectx, pos=lo)
            if vals:
                cur = env.get(key, set())
                merged = cur | vals
                if len(merged) <= _MAX_VALS and merged != cur:
                    env[key] = merged
                    changed = True
        if not changed:
            break

    act.shell_cmds.extend(_extract_backtick_cmds(idx))
    act.shell_cmds.extend(_extract_delimited_exec(idx, "qx"))

    for callee, o_idx, c_idx in idx.calls:
        if callee not in _PERL_RELEVANT:
            continue
        arg_spans = idx.split_spans(o_idx + 1, c_idx, ",", max_parts=8 if callee in ("system", "exec", "unlink") else 4)
        if not arg_spans:
            continue
        if callee in ("open", "sysopen"):
            if len(arg_spans) >= 3:
                modes = _eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=o_idx) or {""}
                targets = _eval_span(arg_spans[2][0], arg_spans[2][1], ectx, pos=o_idx)
                is_pipe = any("|" in md for md in modes)
                is_write = any(">" in md or "+" in md for md in modes)
                for target in sorted(targets):
                    if is_pipe:
                        act.shell_cmds.append(target)
                    else:
                        act.paths.append((target, "write" if is_write else "read"))
            elif len(arg_spans) == 2:
                for spec in sorted(_eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=o_idx)):
                    if spec.startswith("|") or spec.endswith("|"):
                        act.shell_cmds.append(spec.strip("| "))
                    else:
                        kind = "write" if ">" in spec[:3] or "+" in spec[:3] else "read"
                        target = spec.lstrip("<>+& \t")
                        if target:
                            act.paths.append((target, kind))
        elif callee in ("system", "exec"):
            if len(arg_spans) == 1:
                for v in sorted(_eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=o_idx)):
                    act.shell_cmds.append(v)
            else:
                resolved: list[str] = []
                for a_lo, a_hi in arg_spans:
                    vs = _eval_span(a_lo, a_hi, ectx, pos=o_idx)
                    if vs:
                        resolved.append(next(iter(sorted(vs))))
                if resolved:
                    act.argv_cmds.append(resolved)
        elif callee in ("unlink", "rmtree", "remove_tree"):
            for a_lo, a_hi in arg_spans:
                for v in sorted(_eval_span(a_lo, a_hi, ectx, pos=o_idx)):
                    act.paths.append((v, "delete"))
                    if callee != "unlink":
                        act.destructive_rm.append(v)
        elif callee in ("symlink", "link"):
            for a_lo, a_hi in arg_spans[:2]:
                for v in sorted(_eval_span(a_lo, a_hi, ectx, pos=o_idx)):
                    act.paths.append((v, "write"))
        elif callee in ("do", "require"):
            for v in sorted(_eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=o_idx)):
                if v.startswith(".") or "/" in v:
                    act.imports.append(v)

    for m in re.finditer(r"""\b(system|exec|do|require)\s+(['"])([^'"]+)\2""", code):
        if idx.in_string(m.start()):
            continue
        fn, val = m.group(1), m.group(3)
        if fn in ("system", "exec"):
            act.shell_cmds.append(val)
        elif val.startswith(".") or "/" in val:
            act.imports.append(val)
    return act


_LUA_RELEVANT = frozenset(("os.execute", "io.popen", "io.open", "io.input", "io.lines", "io.output", "os.remove", "os.rename", "dofile", "loadfile"))


def _extract_lua_actions(
    text: str,
    home: str,
    *,
    script_path: str = "",
    cwd: str = "",
    args: Sequence[str] = (),
    env_vars: dict[str, str] | None = None,
) -> ScriptActions:
    act = ScriptActions()
    code = _strip_comments(text, "lua")
    idx = _CodeIndex.build(code, "lua")
    env: dict[str, set[str]] = {}
    ectx = _EvalCtx(
        idx=idx,
        env=env,
        home=home,
        script_path=script_path,
        script_dir=os.path.dirname(script_path) if script_path else "",
        cwd=cwd,
        argv=tuple(args),
        env_vars=dict(env_vars) if env_vars else {},
        concat_op="..",
        lang_family="lua",
    )
    assign_spans: list[tuple[str, int, int]] = []
    for m in re.finditer(r"(?m)^[ \t]*(?:local[ \t]+)?([A-Za-z_]\w*)[ \t]*(?<![=!<>~])=(?!=)([^\n;]+)", code):
        if not idx.in_string(m.start()):
            assign_spans.append((m.group(1), m.start(2), m.end(2)))
    for _ in range(3):
        changed = False
        for name, lo, hi in assign_spans:
            vals = _eval_span(lo, hi, ectx, pos=lo)
            if vals:
                cur = env.get(name, set())
                merged = cur | vals
                if len(merged) <= _MAX_VALS and merged != cur:
                    env[name] = merged
                    changed = True
        if not changed:
            break

    for callee, o_idx, c_idx in idx.calls:
        if callee not in _LUA_RELEVANT:
            continue
        arg_spans = idx.split_spans(o_idx + 1, c_idx, ",", max_parts=3)
        if not arg_spans:
            continue
        a0s = _eval_span(arg_spans[0][0], arg_spans[0][1], ectx, pos=o_idx)
        if callee in ("os.execute", "io.popen"):
            for cmd in sorted(a0s):
                act.shell_cmds.append(cmd)
        elif callee == "io.open":
            modes = _eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=o_idx) if len(arg_spans) > 1 else {"r"}
            is_w = any(any(c in md for c in "wa+") for md in modes)
            for p in sorted(a0s):
                act.paths.append((p, "write" if is_w else "read"))
        elif callee in ("io.input", "io.lines"):
            for p in sorted(a0s):
                act.paths.append((p, "read"))
        elif callee == "io.output":
            for p in sorted(a0s):
                act.paths.append((p, "write"))
        elif callee == "os.remove":
            for p in sorted(a0s):
                act.paths.append((p, "delete"))
        elif callee == "os.rename":
            for p in sorted(a0s):
                act.paths.append((p, "delete"))
            if len(arg_spans) > 1:
                for p in sorted(_eval_span(arg_spans[1][0], arg_spans[1][1], ectx, pos=o_idx)):
                    act.paths.append((p, "write"))
        elif callee in ("dofile", "loadfile"):
            for p in sorted(a0s):
                act.imports.append(p)
                act.paths.append((p, "read"))
    return act


def _awk_sprintf(fmt: str, arg_vals: list[str]) -> str | None:
    """Evaluate a simple constant awk sprintf(fmt, ...) call."""
    out: list[str] = []
    i, n = 0, len(fmt)
    ai = 0
    while i < n:
        ch = fmt[i]
        if ch != "%":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= n:
            return None
        nxt = fmt[i + 1]
        if nxt == "%":
            out.append("%")
            i += 2
            continue
        if ai >= len(arg_vals):
            return None
        raw = arg_vals[ai]
        ai += 1
        if nxt == "s":
            out.append(raw)
        elif nxt == "c":
            try:
                cp = int(raw, 0)
                if 0 <= cp <= 0x10FFFF:
                    out.append(chr(cp))
                else:
                    return None
            except ValueError:
                out.append(raw[:1])
        elif nxt in ("d", "i"):
            try:
                out.append(str(int(raw, 0)))
            except ValueError:
                return None
        elif nxt in ("x", "X", "o"):
            try:
                iv = int(raw, 0)
                out.append(format(iv, nxt))
            except ValueError:
                return None
        else:
            return None
        i += 2
    res = "".join(out)
    return res if len(res) <= _MAX_STR_LEN else None


def _eval_awk_span(
    lo: int,
    hi: int,
    idx: _CodeIndex,
    env: dict[str, set[str]],
    arr_env: dict[str, set[str]],
    home: str,
    argv: tuple[str, ...],
    env_vars: dict[str, str],
    scoped_env: list[tuple[int, int, dict[str, set[str]]]],
    *,
    pos: int = -1,
    depth: int = 0,
) -> set[str]:
    """Evaluate constant Awk string expressions including juxtaposition concat, vars, ENVIRON, ARGV, sprintf, substr."""
    if depth > _MAX_EVAL_DEPTH or lo >= hi:
        return set()
    code = idx.code
    lo, hi = _trim_span(code, lo, hi)
    if lo >= hi or hi - lo > _MAX_STR_LEN * 2:
        return set()
    while lo < hi and code[lo] == "(" and idx.close_of.get(lo) == hi - 1:
        lo, hi = _trim_span(code, lo + 1, hi - 1)
    if lo >= hi:
        return set()

    # Single double-quoted literal
    if code[lo] == '"' and idx.str_end.get(lo) == hi:
        lit = _unquote(code[lo:hi])
        return {lit} if (lit is not None and len(lit) <= _MAX_STR_LEN) else set()

    # Split top-level juxtaposed Awk string atoms (whitespace-separated in Awk)
    atoms: list[tuple[int, int]] = []
    i = lo
    while i < hi:
        while i < hi and code[i] in " \t\r\n":
            i += 1
        if i >= hi:
            break
        a_start = i
        ch = code[i]
        if ch == '"':
            se = idx.str_end.get(i)
            if se is None or se > hi:
                return set()
            i = se
        elif ch == "(":
            ce = idx.close_of.get(i)
            if ce is None or ce >= hi:
                return set()
            i = ce + 1
        elif ch.isalpha() or ch == "_":
            while i < hi and (code[i].isalnum() or code[i] == "_"):
                i += 1
            j = i
            while j < hi and code[j] in " \t":
                j += 1
            if j < hi and code[j] in "([":
                ce = idx.close_of.get(j)
                if ce is None or ce >= hi:
                    return set()
                i = ce + 1
        elif ch.isdigit():
            while i < hi and (code[i].isdigit() or code[i] == "."):
                i += 1
        else:
            # Disallow operators (=, <, >, !, |, &, ?, :, +, -, *, /, %, ,, ;, ~) in pure concat
            return set()
        atoms.append((a_start, i))

    if not atoms:
        return set()
    if len(atoms) > 1:
        parts: list[set[str]] = []
        for a_lo, a_hi in atoms:
            pv = _eval_awk_span(a_lo, a_hi, idx, env, arr_env, home, argv, env_vars, scoped_env, pos=pos, depth=depth + 1)
            if not pv:
                return set()
            parts.append(pv)
        return _cartesian_join(parts)

    # Single atom
    s = code[lo:hi]
    if s.isdigit():
        return {s}
    if re.fullmatch(r"[A-Za-z_]\w*", s):
        out: set[str] = set()
        if pos >= 0 and scoped_env:
            for s_lo, s_hi, senv in scoped_env:
                if s_lo <= pos <= s_hi and s in senv:
                    out |= senv[s]
        if s in env:
            out |= env[s]
        return out if len(out) <= _MAX_VALS else set()

    # Indexed lookup: ENVIRON[...], ARGV[...], arr[...]
    m_arr = re.match(r"([A-Za-z_]\w*)\s*\[", s)
    if m_arr:
        bo = lo + m_arr.end() - 1
        if idx.close_of.get(bo) == hi - 1:
            aname = m_arr.group(1)
            keys = _eval_awk_span(bo + 1, hi - 1, idx, env, arr_env, home, argv, env_vars, scoped_env, pos=pos, depth=depth + 1)
            if not keys:
                return set()
            if aname == "ENVIRON":
                out_e: set[str] = set()
                for k in keys:
                    if k == "HOME":
                        out_e.add(home)
                    elif k in env_vars:
                        out_e.add(env_vars[k])
                    out_e |= arr_env.get(f"ENVIRON[{k}]", set())
                return out_e if len(out_e) <= _MAX_VALS else set()
            if aname == "ARGV":
                out_a: set[str] = set()
                for k in keys:
                    if k.isdigit():
                        ki = int(k)
                        if 1 <= ki <= len(argv):
                            out_a.add(argv[ki - 1])
                    out_a |= arr_env.get(f"ARGV[{k}]", set())  # what the program itself put there
                return out_a if len(out_a) <= _MAX_VALS else set()
            out_arr: set[str] = set()
            for k in keys:
                out_arr |= arr_env.get(f"{aname}[{k}]", set())
            return out_arr if len(out_arr) <= _MAX_VALS else set()

    # Function calls: sprintf, substr, tolower, toupper
    m_fn = re.match(r"([A-Za-z_]\w*)\s*\(", s)
    if m_fn:
        po = lo + m_fn.end() - 1
        if idx.close_of.get(po) == hi - 1:
            fname = m_fn.group(1)
            arg_spans = idx.split_spans(po + 1, hi - 1, ",")
            if fname == "sprintf" and arg_spans:
                fmts = _eval_awk_span(arg_spans[0][0], arg_spans[0][1], idx, env, arr_env, home, argv, env_vars, scoped_env, pos=pos, depth=depth + 1)
                if not fmts:
                    return set()
                a_sets = [
                    _eval_awk_span(a_lo, a_hi, idx, env, arr_env, home, argv, env_vars, scoped_env, pos=pos, depth=depth + 1)
                    for a_lo, a_hi in arg_spans[1:]
                ]
                if any(not a for a in a_sets):
                    return set()
                arg_vals = [next(iter(sorted(a))) for a in a_sets]
                out_sp: set[str] = set()
                for f_str in fmts:
                    res = _awk_sprintf(f_str, arg_vals)
                    if res is not None:
                        out_sp.add(res)
                return out_sp
            if fname == "substr" and len(arg_spans) in (2, 3):
                srcs = _eval_awk_span(arg_spans[0][0], arg_spans[0][1], idx, env, arr_env, home, argv, env_vars, scoped_env, pos=pos, depth=depth + 1)
                starts = _eval_awk_span(arg_spans[1][0], arg_spans[1][1], idx, env, arr_env, home, argv, env_vars, scoped_env, pos=pos, depth=depth + 1)
                lens = (
                    _eval_awk_span(arg_spans[2][0], arg_spans[2][1], idx, env, arr_env, home, argv, env_vars, scoped_env, pos=pos, depth=depth + 1)
                    if len(arg_spans) == 3
                    else None
                )
                out_sub: set[str] = set()
                for src in srcs:
                    for st in starts:
                        if not st.isdigit():
                            continue
                        idx0 = max(0, int(st) - 1)
                        if lens is None:
                            out_sub.add(src[idx0:])
                        else:
                            for ln in lens:
                                if ln.isdigit():
                                    out_sub.add(src[idx0 : idx0 + int(ln)])
                return out_sub if len(out_sub) <= _MAX_VALS else set()
            if fname in ("tolower", "toupper") and len(arg_spans) == 1:
                srcs = _eval_awk_span(arg_spans[0][0], arg_spans[0][1], idx, env, arr_env, home, argv, env_vars, scoped_env, pos=pos, depth=depth + 1)
                return {v.lower() if fname == "tolower" else v.upper() for v in srcs}

    return set()


def _awk_expr_end(code: str, idx: _CodeIndex, start: int, stop_chars: str) -> int:
    """Advance from ``start`` over an Awk expression using O(1) bracket/string jumps."""
    n = len(code)
    i = start
    steps = 0
    while i < n and steps < 256:
        se = idx.str_end.get(i)
        if se is not None:
            i = se
            steps += 1
            continue
        ce = idx.close_of.get(i)
        if ce is not None:
            i = ce + 1
            steps += 1
            continue
        ch = code[i]
        if ch in stop_chars:
            break
        if ch == "=" and (i + 1 >= n or code[i + 1] != "=") and (i == start or code[i - 1] not in "=!<>~"):
            break
        if ch in "&|=" and i + 1 < n and code[i + 1] == ch:
            break
        if ch in "!<>" and i + 1 < n and code[i + 1] == "=":
            break
        i += 1
        steps += 1
    return i


_AWK_LOOKS_ONLY = frozenset("length isarray typeof".split())


def _awk_file_arguments(
    act: ScriptActions,
    idx: _CodeIndex,
    assigns: list[tuple[str, tuple[int, int] | None, int, int]],
    funcs: dict[str, list[tuple[list[str], int, int]]],
    evaluate: Callable[[int, int], set[str]],
) -> None:
    """Awk opens what stands in ARGV, so every way to change it is a file access; gawk can also call by name."""
    code = idx.code
    if "@" in code:
        for m in re.finditer(r"@\s*(load\b|[A-Za-z_]\w*\s*\()", code):
            if idx.in_string(m.start()) or m.group(1).startswith("include"):
                continue
            act.unverified = True
            called = m.group(1).rstrip("( \t\r\n")
            o_idx = m.end() - 1
            if called != "load" and o_idx in idx.close_of and "system" in evaluate(m.start(1), m.start(1) + len(called)):
                act.shell_cmds += sorted(evaluate(o_idx + 1, idx.close_of[o_idx]))
        for callee, o_idx, c_idx in idx.calls:
            if callee == "readfile" and callee not in funcs:
                act.paths += [(p, "read") for p in sorted(evaluate(o_idx + 1, c_idx))]
    if re.search(r"\b(?:SYMTAB|FUNCTAB)\b", code):
        act.unverified = True
    if "ARGV" not in code:
        return

    # A function that is given ARGV changes it under the name of its own parameter.
    spans: dict[str, dict[int, int]] = {}
    starts: dict[str, list[int]] = {}

    def is_argv(name: str, pos: int) -> bool:
        if name == "ARGV":
            return True
        at = bisect_right(starts.get(name, ()), pos) - 1  # function bodies do not overlap
        return at >= 0 and pos <= spans[name][starts[name][at]]

    passed = [
        (callee, k, code[lo:hi].strip(), lo, o_idx, c_idx)
        for callee, o_idx, c_idx in idx.calls
        if callee not in _AWK_LOOKS_ONLY
        for k, (lo, hi) in enumerate(idx.split_spans(o_idx + 1, c_idx, ",", max_parts=6))
        if hi - lo <= 128 and re.fullmatch(r"\s*[A-Za-z_]\w*(?:\s*\[.*\])?\s*", code[lo:hi], re.S)
    ]
    for step in range(5):
        before = sum(map(len, spans.values()))
        for callee, k, text, lo, _o, _c in passed:
            if is_argv(text, lo):
                for params, b_lo, b_hi in funcs.get(callee, ()):
                    if k < len(params):
                        spans.setdefault(params[k], {})[b_lo] = b_hi
        if sum(map(len, spans.values())) == before:
            break
        act.unverified |= step == 4
        starts = {name: sorted(found) for name, found in spans.items()}

    def add(values: set[str]) -> None:
        act.unverified |= not values
        for value in sorted(values):
            if re.match(r"[A-Za-z_]\w*=", value):
                act.unverified = True  # awk sets a variable instead of opening a file
            elif value not in ("", "-"):
                act.paths.append((value, "read"))

    # The evaluation follows ARGV[n] = ..., but not split(..., ARGV) or a parameter that stands for ARGV.
    read_again = any("ARGV" in code[lo:hi] or any(name in code[lo:hi] for name in spans) for _, _, lo, hi in assigns)
    for name, key_span, r_lo, r_hi in assigns:
        if key_span is not None and is_argv(name, r_lo):
            act.unverified |= read_again and name != "ARGV"
            add(evaluate(r_lo, r_hi))
    for callee, k, text, lo, o_idx, c_idx in passed:
        name = text.split("[", 1)[0].strip()
        if not is_argv(name, lo):
            continue
        if callee in ("sub", "gsub") and k == 2:
            act.unverified = True
        elif name == text and callee == "split" and k == 1:
            act.unverified |= read_again
            parts = idx.split_spans(o_idx + 1, c_idx, ",", max_parts=6)
            seps = evaluate(*parts[2]) if len(parts) > 2 else {" "}
            whole = evaluate(*parts[0])
            if not whole or not seps or any(len(s) > 1 for s in seps):
                act.unverified = True
            else:
                add({piece for s in seps for v in whole for piece in (v.split() if s == " " else v.split(s) if s else list(v))} or {""})
        elif name == text and callee not in funcs:
            act.unverified = True
    for m in re.finditer(r"\bgetline\s+([A-Za-z_]\w*)\s*\[", code):
        if not idx.in_string(m.start()) and is_argv(m.group(1), m.start()):
            act.unverified = True


def _extract_awk_actions(
    text: str,
    home: str,
    *,
    args: Sequence[str] = (),
    awk_vars: dict[str, str] | None = None,
    env_vars: dict[str, str] | None = None,
) -> ScriptActions:
    act = ScriptActions()
    code = _strip_comments(text, "awk")
    idx = _CodeIndex.build(code, "awk")
    n = len(code)
    argv = tuple(args)
    env_map = dict(env_vars) if env_vars else {}
    env: dict[str, set[str]] = {}
    arr_env: dict[str, set[str]] = {}
    if awk_vars:
        for k, v in awk_vars.items():
            env[k] = {v}

    # Scan Awk variable & array assignments (excluding ==, !=, <=, >=, ~=, +=, etc.)
    assigns: list[tuple[str, tuple[int, int] | None, int, int]] = []
    for m in re.finditer(r"(?<![A-Za-z0-9_])([A-Za-z_]\w*)(?:\s*\[)?", code):
        if idx.in_string(m.start()):
            continue
        name = m.group(1)
        if name in ("BEGIN", "END", "if", "else", "while", "for", "do", "in", "return", "print", "printf", "getline", "delete", "function", "next", "exit"):
            continue
        pos = m.end()
        key_span: tuple[int, int] | None = None
        if code[pos - 1] == "[":
            bc = idx.close_of.get(pos - 1)
            if bc is None:
                continue
            key_span = (pos, bc)
            pos = bc + 1
        while pos < n and code[pos] in " \t":
            pos += 1
        if pos >= n or code[pos] != "=":
            continue
        if pos + 1 < n and code[pos + 1] == "=":
            continue
        if pos > 0 and code[pos - 1] in "=!<>~+-*/%^":
            continue
        r_start = pos + 1
        r_end = _awk_expr_end(code, idx, r_start, ";\n}),")
        r_lo, r_hi = _trim_span(code, r_start, r_end)
        if r_lo < r_hi:
            assigns.append((name, key_span, r_lo, r_hi))

    scoped_env: list[tuple[int, int, dict[str, set[str]]]] = []
    for _ in range(4):
        changed = False
        for name, key_span, r_lo, r_hi in assigns:
            vals = _eval_awk_span(r_lo, r_hi, idx, env, arr_env, home, argv, env_map, scoped_env, pos=r_lo)
            if not vals:
                continue
            if key_span is None:
                cur = env.get(name, set())
                merged = cur | vals
                if len(merged) <= _MAX_VALS and merged != cur:
                    env[name] = merged
                    changed = True
            else:
                keys = _eval_awk_span(key_span[0], key_span[1], idx, env, arr_env, home, argv, env_map, scoped_env, pos=r_lo)
                for k in keys:
                    ak = f"{name}[{k}]"
                    cur = arr_env.get(ak, set())
                    merged = cur | vals
                    if len(merged) <= _MAX_VALS and merged != cur:
                        arr_env[ak] = merged
                        changed = True
        if not changed:
            break

    # Bind constant arguments passed to Awk user-defined functions: function f(p1, p2) { ... }
    awk_funcs: dict[str, list[tuple[list[str], int, int]]] = {}
    for m in re.finditer(r"\bfunction\s+([A-Za-z_]\w*)\s*\(", code):
        if idx.in_string(m.start()):
            continue
        po = m.end() - 1
        pc = idx.close_of.get(po)
        if pc is None:
            continue
        params = [p.strip() for p in code[po + 1 : pc].split(",") if re.fullmatch(r"[A-Za-z_]\w*", p.strip())]
        if not params:
            continue
        i = pc + 1
        while i < n and code[i] in " \t\r\n":
            i += 1
        if i < n and code[i] == "{" and i in idx.close_of:
            defs = awk_funcs.setdefault(m.group(1), [])
            if len(defs) < 4:  # awk refuses a second definition
                defs.append((params, i + 1, idx.close_of[i]))

    if awk_funcs:
        smap: dict[tuple[int, int], dict[str, set[str]]] = {}
        for callee, o_idx, c_idx in idx.calls:
            defs = awk_funcs.get(callee)
            if not defs:
                continue
            c_args = idx.split_spans(o_idx + 1, c_idx, ",", max_parts=6)
            for params, b_lo, b_hi in defs:
                senv = smap.setdefault((b_lo, b_hi), {})
                for k, p_name in enumerate(params):
                    if k < len(c_args):
                        vals = _eval_awk_span(c_args[k][0], c_args[k][1], idx, env, arr_env, home, argv, env_map, scoped_env, pos=o_idx)
                        if vals:
                            cur = senv.get(p_name, set())
                            merged = cur | vals
                            if len(merged) <= _MAX_VALS:
                                senv[p_name] = merged
        scoped_env = [(lo, hi, senv) for (lo, hi), senv in smap.items() if senv]

    _awk_file_arguments(act, idx, assigns, awk_funcs, lambda lo, hi: _eval_awk_span(lo, hi, idx, env, arr_env, home, argv, env_map, scoped_env, pos=lo))

    # system(expr)
    for callee, o_idx, c_idx in idx.calls:
        if callee != "system":
            continue
        arg_spans = idx.split_spans(o_idx + 1, c_idx, ",", max_parts=1)
        if not arg_spans:
            continue
        cmds = _eval_awk_span(arg_spans[0][0], arg_spans[0][1], idx, env, arr_env, home, argv, env_map, scoped_env, pos=o_idx)
        if cmds:
            for cmd in sorted(cmds):
                act.shell_cmds.append(cmd)
        else:
            act.opaque_exec.append("awk system")

    # getline [lvalue] < expr
    for m in re.finditer(r"\bgetline\b", code):
        if idx.in_string(m.start()):
            continue
        pos = m.end()
        while pos < n and code[pos] in " \t":
            pos += 1
        # Optional lvalue: ident, ident[...], or $expr ($0, $1, $(i))
        if pos < n and code[pos] == "$":
            pos += 1
            if pos < n and code[pos] == "(" and pos in idx.close_of:
                pos = idx.close_of[pos] + 1
            else:
                while pos < n and (code[pos].isalnum() or code[pos] == "_"):
                    pos += 1
            while pos < n and code[pos] in " \t":
                pos += 1
        elif pos < n and (code[pos].isalpha() or code[pos] == "_"):
            while pos < n and (code[pos].isalnum() or code[pos] == "_"):
                pos += 1
            if pos < n and code[pos] == "[" and pos in idx.close_of:
                pos = idx.close_of[pos] + 1
            while pos < n and code[pos] in " \t":
                pos += 1
        if pos < n and code[pos] == "<" and (pos + 1 >= n or code[pos + 1] != "="):
            e_start = pos + 1
            e_end = _awk_expr_end(code, idx, e_start, ";\n}),]{|?:<>~")
            e_lo, e_hi = _trim_span(code, e_start, e_end)
            if e_lo < e_hi:
                paths = _eval_awk_span(e_lo, e_hi, idx, env, arr_env, home, argv, env_map, scoped_env, pos=m.start())
                if paths:
                    for p in sorted(paths):
                        act.paths.append((p, "read"))
                else:
                    act.unverified = True

    # expr |&? getline (strict O(N) using pre-indexed str_start/open_of and monotonic min_j)
    min_j = 0
    for m in re.finditer(r"(?<!\|)\|&?\s*getline\b", code):
        if idx.in_string(m.start()):
            continue
        j = m.start() - 1
        while j >= min_j and code[j] in " \t":
            j -= 1
        e_end = j + 1
        steps = 0
        while j >= min_j and steps < 256:
            if j in idx.open_of:
                j = idx.open_of[j] - 1
                steps += 1
                continue
            if j in idx.str_start:
                j = idx.str_start[j] - 1
                steps += 1
                continue
            ch = code[j]
            if ch in ";\n{}(),?:|" or (ch == "=" and (j == min_j or code[j - 1] not in "!<>=")):
                break
            if ch == "&" and j > min_j and code[j - 1] == "&":
                break
            j -= 1
            steps += 1
        min_j = m.end()
        e_lo, e_hi = _trim_span(code, j + 1, e_end)
        if e_lo < e_hi:
            cmds = _eval_awk_span(e_lo, e_hi, idx, env, arr_env, home, argv, env_map, scoped_env, pos=m.start())
            if cmds:
                for cmd in sorted(cmds):
                    act.shell_cmds.append(cmd)
            else:
                act.opaque_exec.append("awk pipe getline")

    # print / printf ... >>? expr  AND  print / printf ... |&? expr (strict O(N) via scanned_until)
    scanned_until = 0
    for m in re.finditer(r"\bprintf?\b", code):
        if m.start() < scanned_until or idx.in_string(m.start()):
            continue
        i = m.end()
        while i < n:
            se = idx.str_end.get(i)
            if se is not None:
                i = se
                continue
            ce = idx.close_of.get(i)
            if ce is not None:
                i = ce + 1
                continue
            ch = code[i]
            if ch in ";\n}":
                break
            if ch == ">" and (i + 1 >= n or code[i + 1] != "="):
                e_start = i + 2 if (i + 1 < n and code[i + 1] == ">") else i + 1
                e_end = _awk_expr_end(code, idx, e_start, ";\n}),|")
                e_lo, e_hi = _trim_span(code, e_start, e_end)
                if e_lo < e_hi:
                    for p in sorted(_eval_awk_span(e_lo, e_hi, idx, env, arr_env, home, argv, env_map, scoped_env, pos=m.start())):
                        act.paths.append((p, "write"))
                i = e_end
                break
            if ch == "|" and (i + 1 >= n or code[i + 1] != "|"):
                e_start = i + 2 if (i + 1 < n and code[i + 1] == "&") else i + 1
                e_end = _awk_expr_end(code, idx, e_start, ";\n}),")
                e_lo, e_hi = _trim_span(code, e_start, e_end)
                if e_lo < e_hi:
                    cmds = _eval_awk_span(e_lo, e_hi, idx, env, arr_env, home, argv, env_map, scoped_env, pos=m.start())
                    if cmds:
                        for cmd in sorted(cmds):
                            act.shell_cmds.append(cmd)
                    else:
                        act.opaque_exec.append("awk print pipe")
                i = e_end
                break
            i += 1
        scanned_until = i

    # ENVIRON["SECRET_..."] or iterating ENVIRON (O(1) string lookup via idx.str_end)
    for m in re.finditer(r'\bENVIRON\s*\[\s*(?=")', code):
        if idx.in_string(m.start()):
            continue
        qpos = m.end()
        qend = idx.str_end.get(qpos)
        if qend is None:
            continue
        k = qend
        while k < n and code[k] in " \t\r\n":
            k += 1
        if k < n and code[k] == "]":
            key = _unquote(code[qpos:qend])
            if key and _SECRET_ENV_KEY_RE.search(key):
                act.secret_env.append(key)
    if re.search(r"\bfor\s*\(\s*\w+\s+in\s+ENVIRON\s*\)", code):
        act.secret_env.append("ENVIRON")
    # @include "file" (O(1) string lookup via idx.str_end)
    for m in re.finditer(r'@\s*include\s+(?=")', code):
        if idx.in_string(m.start()):
            continue
        qpos = m.end()
        qend = idx.str_end.get(qpos)
        if qend is None:
            continue
        inc = _unquote(code[qpos:qend])
        if inc:
            act.imports.append(inc)
    return act


def _extract_sed_actions(text: str) -> ScriptActions:
    act = ScriptActions()
    _understood, touched = sed_script_files(text)
    for cmd, name in touched:
        if cmd == "e":
            if name:
                act.shell_cmds.append(name)
            else:
                act.opaque_exec.append("sed e")
        elif cmd == "r" and name:
            act.paths.append((name, "read"))
        elif cmd == "w" and name:
            act.paths.append((name, "write"))
    return act


def extract_script_actions(
    lang: str,
    text: str,
    home: str,
    *,
    script_path: str = "",
    cwd: str = "",
    args: Sequence[str] = (),
    awk_vars: dict[str, str] | None = None,
    env_vars: dict[str, str] | None = None,
) -> ScriptActions:
    """Extract concrete file, command, and import actions from a session-written script."""
    if lang in JS_LANGS:
        return _extract_js_actions(text, home, lang, script_path=script_path, cwd=cwd, args=args, env_vars=env_vars)
    if lang == "ruby":
        return _extract_ruby_actions(text, home, script_path=script_path, cwd=cwd, args=args, env_vars=env_vars)
    if lang == "perl":
        return _extract_perl_actions(text, home, script_path=script_path, cwd=cwd, args=args, env_vars=env_vars)
    if lang in ("lua", "luajit"):
        return _extract_lua_actions(text, home, script_path=script_path, cwd=cwd, args=args, env_vars=env_vars)
    if lang in ("awk", "gawk", "mawk", "nawk"):
        return _extract_awk_actions(text, home, args=args, awk_vars=awk_vars, env_vars=env_vars)
    if lang in ("sed", "gsed"):
        return _extract_sed_actions(text)
    return ScriptActions()
