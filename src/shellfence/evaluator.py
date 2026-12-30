"""Abstract interpreter: walks the syntax tree and checks every command that could run.

A ``World`` is one possible shell state (directory and variables). Where the outcome of a command
is not known, both outcomes are followed, so a decision holds for every path through the script.
The worst decision wins; ``ask`` never hides a later ``deny``.
"""

from __future__ import annotations

import ast
import base64
import codecs
import os
import re
import shutil
import stat
import subprocess
import tarfile
import zipfile
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any, Iterable

from .capture import literal_output, sum_value
from .model import RANK, Decision, Inspection, Loss, Policy, allow, ask, deny
from .parser import (
    G_BRACKET,
    SAFE,
    UNKNOWN,
    Atom,
    Node,
    ObfuscationError,
    Redir,
    ShellSyntaxError,
    Var,
    Word,
    activate_globs,
    has_glob,
    parse_command,
    plain,
)
from .paths import (
    Kind,
    _persistence_target,
    access_decision,
    check_sensitive_path,
    expand_glob,
    git_file_status,
    glob_matches_path,
    ignored_by_git,
    in_scope,
    is_harmless_device,
    is_own_temp,
    is_within_workspace,
    normalize,
)
from .interpreters import (
    JS_LANGS,
    SCRIPT_INSPECT_LANGS,
    extract_script_actions,
    imported_module_specs,
    imported_modules,
    python_file_use,
    python_nodes,
)
from .rules import PURE_READS, REGENERABLE, Rules, _GIT_EXEC_CONFIG_RE
from .secrets import blocking_findings

_MAX_WORLDS = 24
_MAX_COMMANDS = 3000
_MAX_TEXT_DEPTH = 6
_METADATA_VERBS = frozenset({"chmod", "chown", "chgrp", "touch", "mkdir", "mkfifo", "mknod"})
_SHEBANG_RE = re.compile(
    r"#!\s*(?:/usr(?:/local)?)?/bin/(?:env\s+(?:-[A-Za-z]+\s+)*)?(?P<interp>sh|bash|zsh|dash|python3?(?:\.\d+)?|node|nodejs|bun|deno|ruby|perl|luajit|lua|gawk|mawk|nawk|awk|gsed|sed)(?:\s+-[A-Za-z0-9]+)*\s*"
)


def _detect_shebang_lang(first_line: str) -> str | None:
    """Map a recognized shebang line to a language key, or None if unrecognized."""
    m = _SHEBANG_RE.fullmatch(first_line.rstrip("\r"))
    if not m:
        return None
    interp = m.group("interp")
    if interp.startswith("python"):
        return "python"
    if interp in ("sh", "bash", "zsh", "dash"):
        return "shell"
    return interp


_SESSION_OUTSIDE_DOWNGRADE = frozenset(
    {"path.outside_workspace_write", "path.outside_workspace_delete", "git.outside_workspace_chdir"}
)
# Rules inside a session-written project script that reflect analyzer uncertainty rather than
# a proven secret read, destructive action, or concrete policy boundary crossing.
_SESSION_UNCERTAIN_PREFIXES = ("obfuscation.", "parser.")
_SESSION_UNCERTAIN_RULES = frozenset(
    {
        "exec.dynamic_shell",
        "path.unknown_cwd",
        "path.unresolved",
        "path.unknown_chdir",
        "fs.no_backup",
        "exec.command_redefined",
        "exec.recursive_function",
        "exec.alias",
        "exec.wrapped_text",
        "exec.temporary_program",
        "exec.sed_script",
        "exec.sed_execute",
        "exec.awk_program",
        "exec.helper_program",
        "exec.inline_makefile",
        "exec.shell_startup_file",
        "exec.editor_commands",
        "exec.database_shell",
        "exec.pager_override",
        "exec.rsync_options",
        "interpreter.unverified_code",
        "git.dynamic_subcommand",
        "git.dynamic_push",
        "git.helper_program",
        "net.config_file",
    }
)
_HOOK_FUNCS = frozenset(
    {"chpwd", "precmd", "preexec", "zshexit", "periodic", "command_not_found_handle", "command_not_found_handler"}
)
_MAKE_VALUED_FLAGS = frozenset({"-I", "-l", "-o", "-W", "-O"})
_SUBPROCESS_CALLS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
_SUBPROCESS_SHELL_CALLS = frozenset({"getoutput", "getstatusoutput"})
_OS_PROC_EXEC = frozenset(
    "execv execve execvp execvpe execl execle execlp execlpe spawnv spawnve spawnvp spawnvpe spawnl spawnle spawnlp spawnlpe posix_spawn posix_spawnp".split()
)
_STARTS_PROGRAMS = ("subprocess", "system", "popen", "exec", "spawn", "pty", "asyncio", "runpy", "importlib", "ctypes")
_SHUTIL_FILE_OPS = frozenset({"copy", "copy2", "copyfile", "copytree", "move"})
_PATH_CONTENT_READ = frozenset({"read_text", "read_bytes"})
_PATH_CONTENT_WRITE = frozenset({"write_text", "write_bytes"})
_DECODE_CODECS = frozenset({"hex", "rot_13", "rot13", "base64", "utf-8", "utf8", "ascii", "latin-1", "latin1"})


def _is_session_uncertain(dec: Decision) -> bool:
    """True when a finding inside a session-written project script stems from analyzer uncertainty."""
    return dec.rule_id.startswith(_SESSION_UNCERTAIN_PREFIXES) or dec.rule_id in _SESSION_UNCERTAIN_RULES


_PyFacts = tuple[
    list[ast.Call],
    dict[str, set[str]],
    dict[str, list[set[str]]],
    dict[str, set[str]],
    dict[str, set[str]],
    set[str],
    dict[str, tuple[str, set[str]]],
    dict[str, set[str]],
    dict[str, set[str]],
]

_MAX_PY_STR_LEN = 8192


def _safe_codecs_decode(val: str, enc: str) -> str | None:
    enc_low = enc.lower().replace("-", "_")
    if enc_low not in ("hex", "rot_13", "rot13", "base64", "utf_8", "utf8", "ascii", "latin_1", "latin1") or len(val) > 20_000:
        return None
    try:
        if enc_low == "hex":
            return bytes.fromhex(val.strip()).decode("utf-8", "ignore")
        if enc_low == "base64":
            return base64.b64decode(val.encode("ascii")).decode("utf-8", "ignore")
        if enc_low in ("rot_13", "rot13"):
            return codecs.decode(val, "rot_13")
        return val
    except (ValueError, UnicodeError, LookupError):
        return None


def _safe_b64decode(val: str) -> str | None:
    if len(val) > 20_000:
        return None
    try:
        return base64.b64decode(val.encode("ascii")).decode("utf-8", "ignore")
    except (ValueError, UnicodeError):
        return None


def _dotted_name(node: ast.AST) -> str:
    """Return dotted attribute chain 'a.b.c' for nested Name/Attribute nodes, else ''."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


@lru_cache(maxsize=256)
def _python_facts(
    text: str,
    home: str,
    argv: tuple[str, ...] | None,
    script_file: str = "",
    cwd: str = "",
    env_items: tuple[tuple[str, str], ...] = (),
) -> _PyFacts | None:
    """Calls, constant values and import aliases of Python source; None when it does not parse.

    The same file is reached many times in one check (loops, shared imports). The result is shared, so
    callers must not change it.
    """
    is_ascii = text.isascii()
    norm_argv = () if (argv and is_ascii and "argv" not in text) else argv
    norm_file = "" if (script_file and is_ascii and "__file__" not in text) else script_file
    norm_cwd = (
        ""
        if (cwd and is_ascii and not any(k in text for k in ("cwd", "abspath", "realpath", "resolve", "absolute")))
        else cwd
    )
    norm_env = () if (env_items and is_ascii and "environ" not in text and "getenv" not in text) else env_items
    if (norm_argv, norm_file, norm_cwd, norm_env) != (argv, script_file, cwd, env_items):
        return _python_facts(text, home, norm_argv, norm_file, norm_cwd, norm_env)
    try:
        nodes = python_nodes(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    calls = [n for n in nodes if isinstance(n, ast.Call)]
    return (
        calls,
        *_collect_python_bindings(
            nodes,
            home,
            None if norm_argv is None else list(norm_argv),
            script_file=norm_file,
            cwd=norm_cwd,
            env_map=dict(norm_env) if norm_env else None,
        ),
    )


def _resolve_py_expr(
    node: ast.AST,
    values: dict[str, set[str]],
    seq_values: dict[str, list[set[str]]],
    aliases: dict[str, set[str]],
    home: str,
    argv: list[str] | None,
    script_file: str = "",
    cwd: str = "",
    env_map: dict[str, str] | None = None,
) -> set[str]:
    """Resolve constant string/path/decoded expressions in a Python AST."""

    def is_os_path(n: ast.AST) -> bool:
        return (isinstance(n, ast.Name) and n.id in aliases["os_path"]) or (
            isinstance(n, ast.Attribute)
            and n.attr == "path"
            and isinstance(n.value, ast.Name)
            and n.value.id in aliases["os"]
        )

    def is_path_ctor(n: ast.AST) -> bool:
        return (isinstance(n, ast.Name) and n.id in aliases["path_ctor"]) or (
            isinstance(n, ast.Attribute)
            and n.attr in ("Path", "PosixPath", "PurePath", "PurePosixPath")
            and isinstance(n.value, ast.Name)
            and n.value.id in aliases["pathlib"]
        )

    def is_os_environ(n: ast.AST) -> bool:
        return (isinstance(n, ast.Name) and n.id in aliases["os_environ"]) or (
            isinstance(n, ast.Attribute)
            and n.attr == "environ"
            and isinstance(n.value, ast.Name)
            and n.value.id in aliases["os"]
        )

    def lookup_env(keys: set[str]) -> set[str]:
        out_e: set[str] = set()
        for k in keys:
            if k == "HOME":
                out_e.add(home)
            elif env_map and k in env_map:
                out_e.add(env_map[k])
        return out_e

    def _parent_dir(p: str) -> str:
        trimmed = p.rstrip("/") or "/"
        d = os.path.dirname(trimmed)
        return d if d else "."

    def rec(n: ast.AST) -> set[str]:
        if isinstance(n, ast.Constant):
            if isinstance(n.value, str):
                return {n.value} if len(n.value) <= _MAX_PY_STR_LEN else set()
            if isinstance(n.value, bytes):
                dec = n.value.decode("utf-8", "ignore")
                return {dec} if len(dec) <= _MAX_PY_STR_LEN else set()
            return set()
        if isinstance(n, ast.Name):
            if n.id == "__file__" and script_file:
                sf = script_file.split(":", 1)[0] if (":" in script_file and not os.path.exists(script_file)) else script_file
                return {sf}
            return values.get(n.id, set())
        if isinstance(n, ast.Attribute):
            if n.attr == "parent":
                vals = rec(n.value)
                return {_parent_dir(v) for v in vals}
            return set()
        if isinstance(n, ast.Subscript):
            if (
                isinstance(n.value, ast.Attribute)
                and n.value.attr == "parents"
                and isinstance(n.slice, ast.Constant)
                and isinstance(n.slice.value, int)
                and 0 <= n.slice.value <= 16
            ):
                vals = rec(n.value.value)
                for _ in range(n.slice.value + 1):
                    vals = {_parent_dir(v) for v in vals}
                return vals
            if is_os_environ(n.value):
                return lookup_env(rec(n.slice))
            if (
                argv is not None
                and isinstance(n.value, ast.Attribute)
                and n.value.attr == "argv"
                and isinstance(n.value.value, ast.Name)
                and n.value.value.id in aliases["sys_mod"]
                and isinstance(n.slice, ast.Constant)
                and isinstance(n.slice.value, int)
                and 1 <= n.slice.value <= len(argv)
            ):
                return {argv[n.slice.value - 1]}
            if isinstance(n.value, ast.Name) and n.value.id in seq_values:
                seq = seq_values[n.value.id]
                if isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, int) and -len(seq) <= n.slice.value < len(seq):
                    return set(seq[n.slice.value])
                out: set[str] = set()
                for item in seq:
                    out |= item
                return out
            if isinstance(n.value, (ast.List, ast.Tuple)) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, int):
                elts = n.value.elts
                if -len(elts) <= n.slice.value < len(elts):
                    return rec(elts[n.slice.value])
            return set()
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            left, right = rec(n.left), rec(n.right)
            if left and right:
                out = {a + b for a in left for b in right if len(a) + len(b) <= _MAX_PY_STR_LEN}
                return out if len(out) <= 50 else set()
            return set()
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div):
            left, right = rec(n.left), rec(n.right)
            if left and right:
                out = {os.path.join(a, b) for a in left for b in right if len(a) + len(b) + 1 <= _MAX_PY_STR_LEN}
                return out if len(out) <= 50 else set()
            return set()
        if isinstance(n, ast.JoinedStr):
            parts: list[set[str]] = []
            for item in n.values:
                if isinstance(item, ast.FormattedValue):
                    got = rec(item.value) if item.conversion == -1 and item.format_spec is None else set()
                else:
                    got = rec(item)
                if not got:
                    return set()
                parts.append(got)
            out = {""}
            for p in parts:
                out = {a + b for a in out for b in p if len(a) + len(b) <= _MAX_PY_STR_LEN}
                if not out or len(out) > 50:
                    return set()
            return out
        if isinstance(n, ast.Call):
            fn = n.func
            if isinstance(fn, ast.Attribute) and fn.attr == "home" and is_path_ctor(fn.value) and not n.args:
                return {home}
            if isinstance(fn, ast.Attribute) and fn.attr == "cwd" and is_path_ctor(fn.value) and not n.args:
                return {cwd or "."}
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["os_getcwd"])
                or (isinstance(fn, ast.Attribute) and fn.attr == "getcwd" and isinstance(fn.value, ast.Name) and fn.value.id in aliases["os"])
            ) and not n.args:
                return {cwd or "."}
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["os_getenv"])
                or (isinstance(fn, ast.Attribute) and fn.attr == "getenv" and isinstance(fn.value, ast.Name) and fn.value.id in aliases["os"])
                or (isinstance(fn, ast.Attribute) and fn.attr == "get" and is_os_environ(fn.value))
            ) and n.args:
                got = lookup_env(rec(n.args[0]))
                if got:
                    return got
                if len(n.args) >= 2:
                    return rec(n.args[1])
                return set()
            if isinstance(fn, ast.Attribute) and fn.attr in ("resolve", "absolute") and not n.args:
                vals = rec(fn.value)
                base = cwd or "."
                return {os.path.normpath(os.path.join(base, v) if not os.path.isabs(v) else v) for v in vals}
            if isinstance(fn, ast.Attribute) and fn.attr == "with_name" and len(n.args) == 1:
                bases, names = rec(fn.value), rec(n.args[0])
                if bases and names:
                    out = {os.path.join(os.path.dirname(b), nm) for b in bases for nm in names}
                    return out if len(out) <= 50 else set()
                return set()
            if isinstance(fn, ast.Attribute) and fn.attr == "with_suffix" and len(n.args) == 1:
                bases, sufs = rec(fn.value), rec(n.args[0])
                if bases and sufs:
                    out = {os.path.splitext(b)[0] + sf for b in bases for sf in sufs}
                    return out if len(out) <= 50 else set()
                return set()
            if isinstance(fn, ast.Attribute) and fn.attr == "with_stem" and len(n.args) == 1:
                bases, stems = rec(fn.value), rec(n.args[0])
                if bases and stems:
                    out = {os.path.join(os.path.dirname(b), st + os.path.splitext(b)[1]) for b in bases for st in stems}
                    return out if len(out) <= 50 else set()
                return set()
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["os_dirname"])
                or (isinstance(fn, ast.Attribute) and fn.attr == "dirname" and is_os_path(fn.value))
            ) and len(n.args) == 1:
                return {_parent_dir(v) for v in rec(n.args[0])}
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["os_norm"])
                or (isinstance(fn, ast.Attribute) and fn.attr in ("abspath", "realpath", "normpath") and is_os_path(fn.value))
            ) and len(n.args) == 1:
                vals = rec(n.args[0])
                is_abs_fn = (isinstance(fn, ast.Attribute) and fn.attr in ("abspath", "realpath")) or (
                    isinstance(fn, ast.Name) and fn.id in aliases["os_abspath"]
                )
                base = cwd or "."
                return {
                    os.path.normpath(os.path.join(base, v) if (is_abs_fn and not os.path.isabs(v)) else v)
                    for v in vals
                }
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["os_fspath"])
                or (isinstance(fn, ast.Attribute) and fn.attr in ("fspath", "fsdecode", "fsencode") and isinstance(fn.value, ast.Name) and fn.value.id in aliases["os"])
            ) and len(n.args) == 1:
                return rec(n.args[0])
            if isinstance(fn, ast.Name) and fn.id == "chr" and len(n.args) == 1 and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, int):
                code = n.args[0].value
                if 0 <= code <= 0x10FFFF:
                    return {chr(code)}
                return set()
            if isinstance(fn, ast.Name) and fn.id == "compile" and n.args:
                return rec(n.args[0])
            if isinstance(fn, ast.Attribute) and fn.attr == "decode" and not (
                isinstance(fn.value, ast.Name) and fn.value.id in aliases["codecs_mod"]
            ):
                return rec(fn.value)
            # codecs.decode(val, encoding)
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["codecs_decode"])
                or (isinstance(fn, ast.Attribute) and fn.attr == "decode" and isinstance(fn.value, ast.Name) and fn.value.id in aliases["codecs_mod"])
            ) and len(n.args) >= 2:
                vals = rec(n.args[0])
                encs = rec(n.args[1])
                out = set()
                for v in vals:
                    for e in encs:
                        dec = _safe_codecs_decode(v, e)
                        if dec is not None:
                            out.add(dec)
                return out
            # bytes.fromhex / bytearray.fromhex
            if isinstance(fn, ast.Attribute) and fn.attr == "fromhex" and isinstance(fn.value, ast.Name) and fn.value.id in ("bytes", "bytearray") and len(n.args) == 1:
                out = set()
                for v in rec(n.args[0]):
                    dec = _safe_codecs_decode(v, "hex")
                    if dec is not None:
                        out.add(dec)
                return out
            # base64.b64decode / urlsafe_b64decode
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["b64decode"])
                or (isinstance(fn, ast.Attribute) and fn.attr in ("b64decode", "urlsafe_b64decode", "decodebytes") and isinstance(fn.value, ast.Name) and fn.value.id in aliases["base64_mod"])
            ) and n.args:
                out = set()
                for v in rec(n.args[0]):
                    dec = _safe_b64decode(v)
                    if dec is not None:
                        out.add(dec)
                return out
            # sep.join([...])
            if isinstance(fn, ast.Attribute) and fn.attr == "join" and len(n.args) == 1 and not is_os_path(fn.value):
                seps = rec(fn.value)
                if seps:
                    arg0 = n.args[0]
                    seq_items: list[set[str]] | None = None
                    if isinstance(arg0, (ast.List, ast.Tuple)):
                        seq_items = [rec(e) for e in arg0.elts]
                    elif isinstance(arg0, ast.Name) and arg0.id in seq_values:
                        seq_items = seq_values[arg0.id]
                    if seq_items is not None and all(seq_items):
                        out = set()
                        for sep in seps:
                            acc = {""}
                            for idx, item_set in enumerate(seq_items):
                                acc = {
                                    (a + sep + b) if idx else b
                                    for a in acc
                                    for b in item_set
                                    if (len(a) + len(sep) + len(b) if idx else len(b)) <= _MAX_PY_STR_LEN
                                }
                                if not acc or len(acc) > 50:
                                    acc = set()
                                    break
                            out |= acc
                        return out if len(out) <= 50 else set()
            # importlib.resources.files(pkg)
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["resources_files"])
                or (_dotted_name(fn) in ("importlib.resources.files", "resources.files"))
            ):
                if n.args:
                    return rec(n.args[0])
                return {"."}
            # Path.joinpath / importlib.resources.files(...).joinpath(...)
            if isinstance(fn, ast.Attribute) and fn.attr == "joinpath" and n.args:
                base_set = rec(fn.value)
                arg_sets = [rec(a) for a in n.args]
                if base_set and all(arg_sets):
                    out = set(base_set)
                    for aset in arg_sets:
                        out = {os.path.join(a, b) for a in out for b in aset if len(a) + len(b) + 1 <= _MAX_PY_STR_LEN}
                        if not out or len(out) > 50:
                            return set()
                    return out
                return set()
            if (is_path_ctor(fn) or (isinstance(fn, ast.Name) and fn.id == "str")) and n.args:
                if len(n.args) == 1:
                    return rec(n.args[0])
                resolved_args = [rec(a) for a in n.args]
                if all(resolved_args):
                    out = {""}
                    for arg_set in resolved_args:
                        out = {os.path.join(a, b) if a else b for a in out for b in arg_set if len(a) + len(b) + 1 <= _MAX_PY_STR_LEN}
                        if not out or len(out) > 50:
                            return set()
                    return out
                return set()
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["os_join"])
                or (isinstance(fn, ast.Attribute) and fn.attr == "join" and is_os_path(fn.value))
            ) and n.args:
                resolved_args = [rec(a) for a in n.args]
                if all(resolved_args):
                    out = {""}
                    for arg_set in resolved_args:
                        out = {os.path.join(a, b) if a else b for a in out for b in arg_set if len(a) + len(b) + 1 <= _MAX_PY_STR_LEN}
                        if not out or len(out) > 50:
                            return set()
                    return out
                return set()
            if (
                (isinstance(fn, ast.Name) and fn.id in aliases["os_expand"])
                or (isinstance(fn, ast.Attribute) and fn.attr == "expanduser" and is_os_path(fn.value))
            ) and len(n.args) == 1:
                vals = rec(n.args[0])
                return {home + v[1:] if v == "~" or v.startswith("~/") else v for v in vals}
            if isinstance(fn, ast.Attribute) and fn.attr == "expanduser" and not n.args:
                vals = rec(fn.value)
                return {home + v[1:] if v == "~" or v.startswith("~/") else v for v in vals}
        return set()

    return rec(node)


def _collect_python_bindings(
    nodes: Iterable[ast.AST],
    home: str,
    argv: list[str] | None = None,
    *,
    script_file: str = "",
    cwd: str = "",
    env_map: dict[str, str] | None = None,
) -> tuple[
    dict[str, set[str]],
    dict[str, list[set[str]]],
    dict[str, set[str]],
    dict[str, set[str]],
    set[str],
    dict[str, tuple[str, set[str]]],
    dict[str, set[str]],
    dict[str, set[str]],
]:
    """Resolve constant string/path expressions, import aliases, and dynamic handles in a Python AST."""
    aliases: dict[str, set[str]] = {
        "os": set(),
        "os_path": set(),
        "os_environ": set(),
        "os_exec": set(),
        "os_proc": set(),
        "os_open": set(),
        "os_link": set(),
        "os_join": set(),
        "os_expand": set(),
        "os_dirname": set(),
        "os_norm": set(),
        "os_abspath": set(),
        "os_getcwd": set(),
        "os_fspath": set(),
        "os_getenv": set(),
        "subprocess": set(),
        "subprocess_fn": set(),
        "subprocess_shell_fn": set(),
        "shutil": set(),
        "shutil_rmtree": set(),
        "shutil_copy": set(),
        "pathlib": set(),
        "path_ctor": set(),
        "io_open": set(),
        "io_mod": set(),
        "codecs_mod": set(),
        "codecs_decode": set(),
        "base64_mod": set(),
        "b64decode": set(),
        "tokenize_mod": set(),
        "tokenize_open": set(),
        "linecache_mod": set(),
        "linecache_fn": set(),
        "fileinput_mod": set(),
        "fileinput_fn": set(),
        "dotenv_mod": set(),
        "dotenv_fn": set(),
        "tarfile_imported": set(),
        "zipfile_imported": set(),
        "configparser_imported": set(),
        "importlib_mod": set(),
        "import_module": set(),
        "spec_from_file": set(),
        "source_loader": set(),
        "resources_files": set(),
        "runpy_mod": set(),
        "run_path": set(),
        "run_module": set(),
        "zipimport_mod": set(),
        "zipimporter": set(),
        "ctypes_mod": set(),
        "ctypes_ctor": set(),
        "pty_mod": set(),
        "pty_spawn": set(),
        "asyncio_mod": set(),
        "asyncio_shell": set(),
        "asyncio_exec": set(),
        "sys_mod": {"sys"},
        "builtins_mod": set(),
    }
    for n in nodes:
        if isinstance(n, ast.Import):
            for a in n.names:
                bound_as = a.asname or a.name.split(".")[0]
                if a.name == "os":
                    aliases["os"].add(bound_as)
                elif a.name == "os.path":
                    if a.asname:
                        aliases["os_path"].add(a.asname)
                    else:
                        aliases["os"].add("os")
                elif a.name == "subprocess":
                    aliases["subprocess"].add(bound_as)
                elif a.name == "shutil":
                    aliases["shutil"].add(bound_as)
                elif a.name == "pathlib":
                    aliases["pathlib"].add(bound_as)
                elif a.name == "io":
                    aliases["io_mod"].add(bound_as)
                elif a.name == "codecs":
                    aliases["codecs_mod"].add(bound_as)
                elif a.name == "base64":
                    aliases["base64_mod"].add(bound_as)
                elif a.name == "tokenize":
                    aliases["tokenize_mod"].add(bound_as)
                elif a.name == "linecache":
                    aliases["linecache_mod"].add(bound_as)
                elif a.name == "fileinput":
                    aliases["fileinput_mod"].add(bound_as)
                elif a.name == "dotenv":
                    aliases["dotenv_mod"].add(bound_as)
                elif a.name == "tarfile":
                    aliases["tarfile_imported"].add(bound_as)
                elif a.name == "zipfile":
                    aliases["zipfile_imported"].add(bound_as)
                elif a.name == "configparser":
                    aliases["configparser_imported"].add(bound_as)
                elif a.name == "importlib" or a.name.startswith("importlib."):
                    aliases["importlib_mod"].add(bound_as)
                elif a.name == "runpy":
                    aliases["runpy_mod"].add(bound_as)
                elif a.name == "zipimport":
                    aliases["zipimport_mod"].add(bound_as)
                elif a.name == "ctypes":
                    aliases["ctypes_mod"].add(bound_as)
                elif a.name == "pty":
                    aliases["pty_mod"].add(bound_as)
                elif a.name == "asyncio":
                    aliases["asyncio_mod"].add(bound_as)
                elif a.name == "sys":
                    aliases["sys_mod"].add(bound_as)
                elif a.name == "builtins":
                    aliases["builtins_mod"].add(bound_as)
        elif isinstance(n, ast.ImportFrom) and not n.level and n.module:
            mod = n.module
            for a in n.names:
                local = a.asname or a.name
                if mod == "os":
                    if a.name in ("system", "popen"):
                        aliases["os_exec"].add(local)
                    elif a.name in _OS_PROC_EXEC:
                        aliases["os_proc"].add(local)
                    elif a.name == "open":
                        aliases["os_open"].add(local)
                    elif a.name in ("symlink", "link"):
                        aliases["os_link"].add(local)
                    elif a.name == "path":
                        aliases["os_path"].add(local)
                    elif a.name == "environ":
                        aliases["os_environ"].add(local)
                    elif a.name == "getcwd":
                        aliases["os_getcwd"].add(local)
                    elif a.name in ("fspath", "fsdecode", "fsencode"):
                        aliases["os_fspath"].add(local)
                    elif a.name == "getenv":
                        aliases["os_getenv"].add(local)
                elif mod == "os.path":
                    if a.name == "join":
                        aliases["os_join"].add(local)
                    elif a.name == "expanduser":
                        aliases["os_expand"].add(local)
                    elif a.name == "dirname":
                        aliases["os_dirname"].add(local)
                    elif a.name in ("abspath", "realpath", "normpath"):
                        aliases["os_norm"].add(local)
                        if a.name in ("abspath", "realpath"):
                            aliases["os_abspath"].add(local)
                elif mod == "subprocess":
                    if a.name in _SUBPROCESS_CALLS:
                        aliases["subprocess_fn"].add(local)
                    elif a.name in _SUBPROCESS_SHELL_CALLS:
                        aliases["subprocess_shell_fn"].add(local)
                elif mod == "shutil":
                    if a.name == "rmtree":
                        aliases["shutil_rmtree"].add(local)
                    elif a.name in _SHUTIL_FILE_OPS:
                        aliases["shutil_copy"].add(local)
                elif mod == "pathlib" and a.name in ("Path", "PosixPath", "PurePath", "PurePosixPath"):
                    aliases["path_ctor"].add(local)
                elif mod in ("io", "codecs", "builtins") and a.name in ("open", "FileIO", "open_code"):
                    aliases["io_open"].add(local)
                elif mod == "codecs" and a.name == "decode":
                    aliases["codecs_decode"].add(local)
                elif mod == "base64" and a.name in ("b64decode", "urlsafe_b64decode", "decodebytes"):
                    aliases["b64decode"].add(local)
                elif mod == "tokenize" and a.name == "open":
                    aliases["tokenize_open"].add(local)
                elif mod == "linecache" and a.name in ("getline", "getlines", "updatecache", "checkcache"):
                    aliases["linecache_fn"].add(local)
                elif mod == "fileinput" and a.name in ("input", "FileInput"):
                    aliases["fileinput_fn"].add(local)
                elif mod == "dotenv" and a.name in ("load_dotenv", "dotenv_values"):
                    aliases["dotenv_fn"].add(local)
                elif mod == "tarfile":
                    aliases["tarfile_imported"].add(local)
                elif mod == "zipfile":
                    aliases["zipfile_imported"].add(local)
                elif mod == "configparser":
                    aliases["configparser_imported"].add(local)
                elif mod == "importlib" and a.name == "import_module":
                    aliases["import_module"].add(local)
                elif mod == "importlib.util" and a.name == "spec_from_file_location":
                    aliases["spec_from_file"].add(local)
                elif mod == "importlib.machinery" and a.name in ("SourceFileLoader", "ExtensionFileLoader"):
                    aliases["source_loader"].add(local)
                elif mod == "importlib.resources" and a.name == "files":
                    aliases["resources_files"].add(local)
                elif mod == "runpy":
                    if a.name == "run_path":
                        aliases["run_path"].add(local)
                    elif a.name == "run_module":
                        aliases["run_module"].add(local)
                elif mod == "zipimport" and a.name == "zipimporter":
                    aliases["zipimporter"].add(local)
                elif mod == "ctypes" and a.name in ("CDLL", "PyDLL", "WinDLL", "OleDLL", "cdll"):
                    aliases["ctypes_ctor"].add(local)
                elif mod == "pty" and a.name == "spawn":
                    aliases["pty_spawn"].add(local)
                elif mod == "asyncio":
                    if a.name == "create_subprocess_shell":
                        aliases["asyncio_shell"].add(local)
                    elif a.name == "create_subprocess_exec":
                        aliases["asyncio_exec"].add(local)

    values: dict[str, set[str]] = {}
    seq_values: dict[str, list[set[str]]] = {}

    def resolve(node: ast.AST) -> set[str]:
        return _resolve_py_expr(node, values, seq_values, aliases, home, argv, script_file=script_file, cwd=cwd, env_map=env_map)

    calls: dict[str, list[ast.Call]] = {}
    for n in nodes:
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
            calls.setdefault(n.func.id, []).append(n)

    sources: list[tuple[str, ast.expr]] = []
    seq_sources: list[tuple[str, list[ast.expr]]] = []
    assign_pairs: list[tuple[str, ast.expr]] = []

    def _add_assign(target: ast.expr, val: ast.expr) -> None:
        if isinstance(target, ast.Name):
            assign_pairs.append((target.id, val))
            if isinstance(val, (ast.List, ast.Tuple)):
                seq_sources.append((target.id, list(val.elts)))
            else:
                sources.append((target.id, val))
        elif isinstance(target, ast.Tuple) and isinstance(val, ast.Tuple) and len(target.elts) == len(val.elts):
            for te, ve in zip(target.elts, val.elts):
                if isinstance(te, ast.Name):
                    assign_pairs.append((te.id, ve))
                    sources.append((te.id, ve))

    for n in nodes:
        if isinstance(n, ast.Assign):
            for t in n.targets:
                _add_assign(t, n.value)
        elif isinstance(n, ast.AnnAssign) and n.value is not None:
            _add_assign(n.target, n.value)
        elif isinstance(n, ast.NamedExpr):
            _add_assign(n.target, n.value)
        elif isinstance(n, ast.For) and isinstance(n.target, ast.Name):
            if isinstance(n.iter, (ast.List, ast.Tuple)):
                for elt in n.iter.elts:
                    sources.append((n.target.id, elt))
            elif isinstance(n.iter, ast.Name):
                sources.append((n.target.id, n.iter))
        elif isinstance(n, ast.FunctionDef):
            uses = calls.get(n.name, [])
            for k, param in enumerate(n.args.args):
                for c in uses:
                    if k < len(c.args) and not isinstance(c.args[k], ast.Starred):
                        sources.append((param.arg, c.args[k]))

    # Propagate simple variable aliases for modules/functions before/during constant propagation
    _MOD_ALIAS_KEYS = (
        "os", "os_path", "os_environ", "subprocess", "shutil", "pathlib", "io_mod", "codecs_mod",
        "base64_mod", "tokenize_mod", "linecache_mod", "fileinput_mod", "dotenv_mod", "importlib_mod",
        "runpy_mod", "zipimport_mod", "ctypes_mod", "pty_mod", "asyncio_mod", "sys_mod", "builtins_mod",
    )
    _FN_ALIAS_KEYS = (
        "os_exec", "os_proc", "os_open", "os_link", "os_join", "os_expand", "os_dirname", "os_norm",
        "os_abspath", "os_getcwd", "os_fspath", "os_getenv", "subprocess_fn", "subprocess_shell_fn",
        "shutil_rmtree", "shutil_copy", "path_ctor", "io_open", "codecs_decode", "b64decode",
        "tokenize_open", "linecache_fn", "fileinput_fn", "dotenv_fn", "import_module", "spec_from_file",
        "source_loader", "resources_files", "run_path", "run_module", "zipimporter", "ctypes_ctor",
        "pty_spawn", "asyncio_shell", "asyncio_exec",
    )
    mod_vars: dict[str, set[str]] = {}
    cdll_vars: set[str] = set()
    archive_vars: dict[str, tuple[str, set[str]]] = {}
    bound_reads: dict[str, set[str]] = {}
    bound_writes: dict[str, set[str]] = {}

    def _alias_attr(target_name: str, mod_set: set[str], attr_names: set[str]) -> bool:
        added = False
        for attr in attr_names:
            if "os" in mod_set:
                if attr in ("system", "popen"):
                    if target_name not in aliases["os_exec"]:
                        aliases["os_exec"].add(target_name)
                        added = True
                elif attr in _OS_PROC_EXEC and target_name not in aliases["os_proc"]:
                    aliases["os_proc"].add(target_name)
                    added = True
                elif attr == "open" and target_name not in aliases["os_open"]:
                    aliases["os_open"].add(target_name)
                    added = True
                elif attr in ("symlink", "link") and target_name not in aliases["os_link"]:
                    aliases["os_link"].add(target_name)
                    added = True
                elif attr == "path" and target_name not in aliases["os_path"]:
                    aliases["os_path"].add(target_name)
                    added = True
                elif attr == "environ" and target_name not in aliases["os_environ"]:
                    aliases["os_environ"].add(target_name)
                    added = True
                elif attr == "getcwd" and target_name not in aliases["os_getcwd"]:
                    aliases["os_getcwd"].add(target_name)
                    added = True
                elif attr in ("fspath", "fsdecode", "fsencode") and target_name not in aliases["os_fspath"]:
                    aliases["os_fspath"].add(target_name)
                    added = True
                elif attr == "getenv" and target_name not in aliases["os_getenv"]:
                    aliases["os_getenv"].add(target_name)
                    added = True
            if "os_path" in mod_set:
                if attr == "join" and target_name not in aliases["os_join"]:
                    aliases["os_join"].add(target_name)
                    added = True
                elif attr == "expanduser" and target_name not in aliases["os_expand"]:
                    aliases["os_expand"].add(target_name)
                    added = True
                elif attr == "dirname" and target_name not in aliases["os_dirname"]:
                    aliases["os_dirname"].add(target_name)
                    added = True
                elif attr in ("abspath", "realpath", "normpath") and target_name not in aliases["os_norm"]:
                    aliases["os_norm"].add(target_name)
                    if attr in ("abspath", "realpath"):
                        aliases["os_abspath"].add(target_name)
                    added = True
            if "subprocess" in mod_set:
                if attr in _SUBPROCESS_CALLS and target_name not in aliases["subprocess_fn"]:
                    aliases["subprocess_fn"].add(target_name)
                    added = True
                elif attr in _SUBPROCESS_SHELL_CALLS and target_name not in aliases["subprocess_shell_fn"]:
                    aliases["subprocess_shell_fn"].add(target_name)
                    added = True
            if "shutil" in mod_set:
                if attr == "rmtree" and target_name not in aliases["shutil_rmtree"]:
                    aliases["shutil_rmtree"].add(target_name)
                    added = True
                elif attr in _SHUTIL_FILE_OPS and target_name not in aliases["shutil_copy"]:
                    aliases["shutil_copy"].add(target_name)
                    added = True
            if "pathlib" in mod_set and attr in ("Path", "PosixPath", "PurePath", "PurePosixPath") and target_name not in aliases["path_ctor"]:
                aliases["path_ctor"].add(target_name)
                added = True
            if (mod_set & {"io_mod", "codecs_mod", "builtins_mod"}) and attr in ("open", "FileIO", "open_code") and target_name not in aliases["io_open"]:
                aliases["io_open"].add(target_name)
                added = True
            if "tokenize_mod" in mod_set and attr == "open" and target_name not in aliases["tokenize_open"]:
                aliases["tokenize_open"].add(target_name)
                added = True
            if "linecache_mod" in mod_set and attr in ("getline", "getlines", "updatecache", "checkcache") and target_name not in aliases["linecache_fn"]:
                aliases["linecache_fn"].add(target_name)
                added = True
            if "fileinput_mod" in mod_set and attr in ("input", "FileInput") and target_name not in aliases["fileinput_fn"]:
                aliases["fileinput_fn"].add(target_name)
                added = True
            if "importlib_mod" in mod_set and attr == "import_module" and target_name not in aliases["import_module"]:
                aliases["import_module"].add(target_name)
                added = True
            if "runpy_mod" in mod_set:
                if attr == "run_path" and target_name not in aliases["run_path"]:
                    aliases["run_path"].add(target_name)
                    added = True
                elif attr == "run_module" and target_name not in aliases["run_module"]:
                    aliases["run_module"].add(target_name)
                    added = True
        return added

    def _mod_keys_of(expr: ast.AST) -> set[str]:
        if isinstance(expr, ast.Name):
            out_m = {k for k in _MOD_ALIAS_KEYS if expr.id in aliases[k]}
            if expr.id in mod_vars:
                for mv in mod_vars[expr.id]:
                    for mk, ak in (
                        ("os", "os"), ("subprocess", "subprocess"), ("shutil", "shutil"), ("pathlib", "pathlib"),
                        ("io", "io_mod"), ("codecs", "codecs_mod"), ("builtins", "builtins_mod"),
                        ("tokenize", "tokenize_mod"), ("linecache", "linecache_mod"), ("fileinput", "fileinput_mod"),
                        ("importlib", "importlib_mod"), ("runpy", "runpy_mod"),
                    ):
                        if mv == mk:
                            out_m.add(ak)
            return out_m
        if isinstance(expr, ast.Attribute) and expr.attr == "path" and isinstance(expr.value, ast.Name) and expr.value.id in aliases["os"]:
            return {"os_path"}
        return set()

    for _ in range(6):
        changed = False
        for name, val in assign_pairs:
            if isinstance(val, ast.Name):
                if val.id == "open" and name not in aliases["io_open"]:
                    aliases["io_open"].add(name)
                    changed = True
                for ak in (*_MOD_ALIAS_KEYS, *_FN_ALIAS_KEYS):
                    if val.id in aliases[ak] and name not in aliases[ak]:
                        aliases[ak].add(name)
                        changed = True
            elif isinstance(val, ast.Attribute):
                ms = _mod_keys_of(val.value)
                if ms and _alias_attr(name, ms, {val.attr}):
                    changed = True
            elif isinstance(val, ast.Call) and isinstance(val.func, ast.Name) and val.func.id == "getattr" and len(val.args) >= 2:
                ms = _mod_keys_of(val.args[0])
                attrs_s = resolve(val.args[1])
                if ms and attrs_s and _alias_attr(name, ms, attrs_s):
                    changed = True
        for name, elts in seq_sources:
            resolved_elts = [resolve(e) for e in elts]
            if resolved_elts and all(resolved_elts):
                if seq_values.get(name) != resolved_elts:
                    seq_values[name] = resolved_elts
                    changed = True
        for name, expr in sources:
            if isinstance(expr, ast.Name) and expr.id in seq_values:
                vals: set[str] = set()
                for item in seq_values[expr.id]:
                    vals |= item
            else:
                vals = resolve(expr)
            if vals:
                cur = values.get(name, set())
                merged = cur | vals
                if len(merged) <= 50 and merged != cur:
                    values[name] = merged
                    changed = True
        if not changed:
            break

    # Bound Path method aliases: r = p.read_text / w = p.write_text
    for name, val in assign_pairs:
        if isinstance(val, ast.Attribute):
            if val.attr in _PATH_CONTENT_READ:
                ps = resolve(val.value)
                if ps:
                    bound_reads.setdefault(name, set()).update(ps)
            elif val.attr in _PATH_CONTENT_WRITE:
                ps = resolve(val.value)
                if ps:
                    bound_writes.setdefault(name, set()).update(ps)

    def _classify_call_binding(var_name: str, val: ast.AST) -> None:
        if not isinstance(val, ast.Call):
            return
        fn = val.func
        # importlib.import_module(...) / __import__(...)
        if (
            (isinstance(fn, ast.Name) and (fn.id == "__import__" or fn.id in aliases["import_module"]))
            or (isinstance(fn, ast.Attribute) and fn.attr == "import_module" and isinstance(fn.value, ast.Name) and fn.value.id in aliases["importlib_mod"])
        ) and val.args:
            mods = resolve(val.args[0])
            if mods:
                mod_vars.setdefault(var_name, set()).update(mods)
        # ctypes.CDLL(...) / CDLL(...) / ctypes.cdll.LoadLibrary(...)
        if (
            (isinstance(fn, ast.Name) and fn.id in aliases["ctypes_ctor"])
            or (isinstance(fn, ast.Attribute) and fn.attr in ("CDLL", "PyDLL", "WinDLL", "OleDLL") and isinstance(fn.value, ast.Name) and fn.value.id in aliases["ctypes_mod"])
            or (_dotted_name(fn).endswith(".cdll.LoadLibrary") and aliases["ctypes_mod"])
        ):
            cdll_vars.add(var_name)
        # tarfile.open(...) / zipfile.ZipFile(...)
        if val.args:
            if (isinstance(fn, ast.Attribute) and fn.attr in ("open", "TarFile") and isinstance(fn.value, ast.Name) and fn.value.id in aliases["tarfile_imported"]) or (
                isinstance(fn, ast.Name) and fn.id in aliases["tarfile_imported"]
            ):
                arcs = resolve(val.args[0])
                if arcs:
                    archive_vars[var_name] = ("tar", arcs)
            elif (isinstance(fn, ast.Attribute) and fn.attr == "ZipFile" and isinstance(fn.value, ast.Name) and fn.value.id in aliases["zipfile_imported"]) or (
                isinstance(fn, ast.Name) and fn.id in aliases["zipfile_imported"]
            ):
                arcs = resolve(val.args[0])
                if arcs:
                    archive_vars[var_name] = ("unzip", arcs)

    for n in nodes:
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    _classify_call_binding(t.id, n.value)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            _classify_call_binding(n.target.id, n.value)
        elif isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
            _classify_call_binding(n.target.id, n.value)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if isinstance(item.optional_vars, ast.Name):
                    _classify_call_binding(item.optional_vars.id, item.context_expr)

    # Propagate aliases created from dynamic mod_vars (e.g. m = importlib.import_module("os"); f = m.system)
    if mod_vars:
        for name, val in assign_pairs:
            if isinstance(val, ast.Attribute):
                ms = _mod_keys_of(val.value)
                if ms:
                    _alias_attr(name, ms, {val.attr})
            elif isinstance(val, ast.Call) and isinstance(val.func, ast.Name) and val.func.id == "getattr" and len(val.args) >= 2:
                ms = _mod_keys_of(val.args[0])
                attrs_s = resolve(val.args[1])
                if ms and attrs_s:
                    _alias_attr(name, ms, attrs_s)

    return values, seq_values, aliases, mod_vars, cdll_vars, archive_vars, bound_reads, bound_writes


def _python_inline_write_targets(text: str, home: str, argv: list[str] | None = None) -> set[str]:
    """Extract constant file paths opened for writing by an inline Python snippet."""
    facts = _python_facts(text, home, None if argv is None else tuple(argv))
    if facts is None:
        return set()
    call_nodes, values, _seq_values, aliases, _mod_vars, _cdll_vars, _archive_vars, _bound_reads, _bound_writes = facts
    out: set[str] = set()

    def resolve_simple(node: ast.AST) -> set[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return {node.value}
        if isinstance(node, ast.Name):
            return values.get(node.id, set())
        if isinstance(node, ast.Call) and len(node.args) == 1:
            fn = node.func
            if (isinstance(fn, ast.Name) and fn.id in aliases["path_ctor"]) or (
                isinstance(fn, ast.Attribute) and fn.attr in ("Path", "PosixPath") and isinstance(fn.value, ast.Name) and fn.value.id in aliases["pathlib"]
            ):
                return resolve_simple(node.args[0])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left, right = resolve_simple(node.left), resolve_simple(node.right)
            if left and right:
                return {os.path.join(a, b) for a in left for b in right}
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = resolve_simple(node.left), resolve_simple(node.right)
            if left and right:
                return {a + b for a in left for b in right}
        return set()

    for node in call_nodes:
        if isinstance(node.func, ast.Name) and (node.func.id == "open" or node.func.id in aliases["io_open"]) and node.args:
            mode: ast.expr | None = node.args[1] if len(node.args) > 1 else None
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode = kw.value
            reading = mode is None or (isinstance(mode, ast.Constant) and mode.value in ("r", "rb", "rt", "br"))
            if not reading:
                out |= resolve_simple(node.args[0])
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _PATH_CONTENT_WRITE:
            out |= resolve_simple(node.func.value)
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "open" and node.args:
            mode = node.args[0]
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode = kw.value
            reading = isinstance(mode, ast.Constant) and mode.value in ("r", "rb", "rt", "br")
            if not reading:
                out |= resolve_simple(node.func.value)
    return {p for p in out if p and "\0" not in p}


def _known_shell_env(w: "World", ctx: "Ctx") -> dict[str, str]:
    """Collect constant environment variable values exported or passed directly to a command."""
    out: dict[str, str] = {}
    for k, v in w.vars:
        if k in w.exported and UNKNOWN not in v and SAFE not in v:
            out[k] = plain(v)
    for k, v in ctx.env:
        if UNKNOWN not in v and SAFE not in v:
            out[k] = plain(v)
        else:
            out.pop(k, None)
    return out


def _session_python_ast_check(
    inner: "Evaluator",
    w: "World",
    real: str,
    text: str,
    args: list[str],
    ctx: "Ctx",
    depth: int = 0,
) -> None:
    """Inspect real file-access and subprocess/os/shutil call sites in a Python script.

    String literals that are not passed to a file-reading or command-executing operation (e.g. test
    fixtures, assertions, messages) and pure existence/stat checks (os.path.exists, Path.exists)
    are never treated as commands or secret reads.
    """
    if inner.only_session_callees and text.isascii() and not any(word in text for word in _STARTS_PROGRAMS):
        return  # only started programs matter here, and nothing in this text can start one
    env_map = _known_shell_env(w, ctx)
    env_items = tuple(sorted(env_map.items()))
    facts = _python_facts(text, inner.home, tuple(args), script_file=real, cwd=w.cwd or "", env_items=env_items)
    if facts is None:
        return
    call_nodes, values, seq_values, aliases, mod_vars, cdll_vars, archive_vars, bound_reads, bound_writes = facts

    def resolve(node: ast.AST) -> set[str]:
        return _resolve_py_expr(
            node,
            values,
            seq_values,
            aliases,
            inner.home,
            args,
            script_file=real,
            cwd=w.cwd or "",
            env_map=env_map or None,
        )

    def module_of(node: ast.AST) -> set[str]:
        """Resolve which stdlib/local module an expression refers to."""
        if isinstance(node, ast.Name):
            out: set[str] = set()
            for mod_key, alias_key in (
                ("os", "os"),
                ("subprocess", "subprocess"),
                ("shutil", "shutil"),
                ("io", "io_mod"),
                ("codecs", "codecs_mod"),
                ("tokenize", "tokenize_mod"),
                ("linecache", "linecache_mod"),
                ("fileinput", "fileinput_mod"),
                ("dotenv", "dotenv_mod"),
                ("runpy", "runpy_mod"),
                ("importlib", "importlib_mod"),
                ("zipimport", "zipimport_mod"),
                ("ctypes", "ctypes_mod"),
                ("pty", "pty_mod"),
                ("asyncio", "asyncio_mod"),
                ("builtins", "builtins_mod"),
                ("sys", "sys_mod"),
            ):
                if node.id in aliases[alias_key]:
                    out.add(mod_key)
            if node.id in mod_vars:
                out |= mod_vars[node.id]
            return out
        if isinstance(node, ast.Call):
            fn = node.func
            if (
                (isinstance(fn, ast.Name) and (fn.id == "__import__" or fn.id in aliases["import_module"]))
                or (isinstance(fn, ast.Attribute) and fn.attr == "import_module" and isinstance(fn.value, ast.Name) and fn.value.id in aliases["importlib_mod"])
            ) and node.args:
                return resolve(node.args[0])
        return set()

    def is_ctypes_handle(node: ast.AST) -> bool:
        if isinstance(node, ast.Name) and node.id in cdll_vars:
            return True
        if isinstance(node, ast.Attribute) and node.attr in ("cdll", "windll", "oledll") and "ctypes" in module_of(node.value):
            return True
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in aliases["ctypes_ctor"]:
                return True
            if isinstance(fn, ast.Attribute) and fn.attr in ("CDLL", "PyDLL", "WinDLL", "OleDLL") and "ctypes" in module_of(fn.value):
                return True
            if isinstance(fn, ast.Attribute) and fn.attr == "LoadLibrary" and is_ctypes_handle(fn.value):
                return True
        return False

    def archive_handle(node: ast.AST) -> tuple[str, set[str]] | None:
        if isinstance(node, ast.Name) and node.id in archive_vars:
            return archive_vars[node.id]
        if isinstance(node, ast.Call) and node.args:
            fn = node.func
            if (isinstance(fn, ast.Attribute) and fn.attr in ("open", "TarFile") and isinstance(fn.value, ast.Name) and fn.value.id in aliases["tarfile_imported"]) or (
                isinstance(fn, ast.Name) and fn.id in aliases["tarfile_imported"]
            ):
                return "tar", resolve(node.args[0])
            if (isinstance(fn, ast.Attribute) and fn.attr == "ZipFile" and isinstance(fn.value, ast.Name) and fn.value.id in aliases["zipfile_imported"]) or (
                isinstance(fn, ast.Name) and fn.id in aliases["zipfile_imported"]
            ):
                return "unzip", resolve(node.args[0])
        return None

    def check_file_paths(paths_set: set[str], kind: Kind, verb: str = "Python file") -> None:
        if inner.only_session_callees:
            return
        for p in sorted(paths_set):
            if p and "\0" not in p:
                inner.path(w, p, kind, verb)

    def resolve_cmd_list(node: ast.AST) -> list[str] | None:
        if isinstance(node, (ast.List, ast.Tuple)):
            parts: list[str] = []
            for elt in node.elts:
                vals = resolve(elt)
                if len(vals) != 1:
                    return None
                val = next(iter(vals))
                if "\0" in val:
                    return None
                parts.append(val)
            return parts or None
        if isinstance(node, ast.Name) and node.id in seq_values:
            parts = []
            for item in seq_values[node.id]:
                if len(item) != 1:
                    return None
                val = next(iter(item))
                if "\0" in val:
                    return None
                parts.append(val)
            return parts or None
        return None

    def open_kind(mode_expr: ast.expr | None, default_read: bool = True) -> Kind:
        if mode_expr is None:
            return "read" if default_read else "write"
        if isinstance(mode_expr, ast.Constant) and isinstance(mode_expr.value, str):
            return "read" if mode_expr.value in ("r", "rb", "rt", "br") else "write"
        return "read"

    def resolve_target(fn: ast.expr) -> tuple[set[str], set[str]]:
        """Return (module_names, attr_names) for obj.attr or getattr(obj, attr_expr)."""
        if isinstance(fn, ast.Attribute):
            return module_of(fn.value), {fn.attr}
        if isinstance(fn, ast.Call) and isinstance(fn.func, ast.Name) and fn.func.id == "getattr" and len(fn.args) >= 2:
            return module_of(fn.args[0]), resolve(fn.args[1])
        return set(), set()

    for node in call_nodes:
        fn = node.func
        target_mods, target_attrs = resolve_target(fn)

        # 0. Dynamic module imports & loader calls (also checked inside preexisting callers).
        if (
            (isinstance(fn, ast.Name) and (fn.id == "__import__" or fn.id in aliases["import_module"]))
            or ("importlib" in target_mods and "import_module" in target_attrs)
        ) and node.args:
            for mod_name in sorted(resolve(node.args[0])):
                if mod_name and "\0" not in mod_name:
                    inner.run_python_module(mod_name, [], w, ctx)
            continue

        is_spec_loader = (
            (isinstance(fn, ast.Name) and (fn.id in aliases["spec_from_file"] or fn.id in aliases["source_loader"]))
            or (_dotted_name(fn) in ("importlib.util.spec_from_file_location", "importlib.machinery.SourceFileLoader", "importlib.machinery.ExtensionFileLoader"))
        )
        if is_spec_loader:
            loc_expr = node.args[1] if len(node.args) >= 2 else next((k.value for k in node.keywords if k.arg in ("location", "path")), None)
            if loc_expr is not None:
                for loc in sorted(resolve(loc_expr)):
                    if loc and "\0" not in loc:
                        if not inner.own_script(w, loc, [], ctx, "python"):
                            inner.check_preexisting_script(w, loc, [], ctx, "python")
                            check_file_paths({loc}, "read")
            continue

        is_run_path = (isinstance(fn, ast.Name) and fn.id in aliases["run_path"]) or ("runpy" in target_mods and "run_path" in target_attrs)
        if is_run_path and node.args:
            for loc in sorted(resolve(node.args[0])):
                if loc and "\0" not in loc:
                    if not inner.own_script(w, loc, [], ctx, "python"):
                        inner.check_preexisting_script(w, loc, [], ctx, "python")
                        check_file_paths({loc}, "read")
            continue

        is_run_mod = (isinstance(fn, ast.Name) and fn.id in aliases["run_module"]) or ("runpy" in target_mods and "run_module" in target_attrs)
        if is_run_mod and node.args:
            for mod_name in sorted(resolve(node.args[0])):
                if mod_name and "\0" not in mod_name:
                    inner.run_python_module(mod_name, [], w, ctx)
            continue

        # 1. Command / process execution calls (strict receiver check + dynamic module/getattr).
        is_os_exec = (isinstance(fn, ast.Name) and fn.id in aliases["os_exec"]) or ("os" in target_mods and bool(target_attrs & {"system", "popen"}))
        if is_os_exec and node.args:
            for cmd in sorted(resolve(node.args[0])):
                if cmd and "\0" not in cmd:
                    inner.run_text(cmd, [w.child(ctx.env)], Ctx(depth=ctx.depth + 1))
            continue

        is_os_proc = (isinstance(fn, ast.Name) and fn.id in aliases["os_proc"]) or ("os" in target_mods and bool(target_attrs & _OS_PROC_EXEC))
        if is_os_proc and node.args:
            pname = fn.id if isinstance(fn, ast.Name) else next(iter(target_attrs & _OS_PROC_EXEC), "")
            if pname.startswith(("execv", "posix_spawn")) and len(node.args) >= 2:
                parts = resolve_cmd_list(node.args[1])
                if parts:
                    inner.command(parts, w.child(ctx.env), Ctx(depth=ctx.depth + 1), {})
            elif pname.startswith("spawnv") and len(node.args) >= 3:
                parts = resolve_cmd_list(node.args[2])
                if parts:
                    inner.command(parts, w.child(ctx.env), Ctx(depth=ctx.depth + 1), {})
            elif pname.startswith(("execl", "spawnl")):
                start_idx = 2 if pname.startswith("spawnl") else 1
                prog_set = resolve(node.args[start_idx - 1])
                if len(prog_set) == 1:
                    prog = next(iter(prog_set))
                    tail = [next(iter(v)) for a in node.args[start_idx:] if len(v := resolve(a)) == 1]
                    argv_cmd = [prog, *tail[1:]] if tail else [prog]
                    inner.command(argv_cmd, w.child(ctx.env), Ctx(depth=ctx.depth + 1), {})
            continue

        is_subproc_shell = (isinstance(fn, ast.Name) and fn.id in aliases["subprocess_shell_fn"]) or (
            "subprocess" in target_mods and bool(target_attrs & _SUBPROCESS_SHELL_CALLS)
        )
        if is_subproc_shell and node.args:
            for cmd in sorted(resolve(node.args[0])):
                if cmd and "\0" not in cmd:
                    inner.run_text(cmd, [w.child(ctx.env)], Ctx(depth=ctx.depth + 1))
            continue

        is_subproc = (isinstance(fn, ast.Name) and fn.id in aliases["subprocess_fn"]) or (
            "subprocess" in target_mods and bool(target_attrs & _SUBPROCESS_CALLS)
        )
        if is_subproc and node.args:
            shell_kw = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
            if shell_kw:
                for cmd in sorted(resolve(node.args[0])):
                    if cmd and "\0" not in cmd:
                        inner.run_text(cmd, [w.child(ctx.env)], Ctx(depth=ctx.depth + 1))
            else:
                parts = resolve_cmd_list(node.args[0])
                if parts:
                    inner.command(parts, w.child(ctx.env), Ctx(depth=ctx.depth + 1), {})
            continue

        is_pty_spawn = (isinstance(fn, ast.Name) and fn.id in aliases["pty_spawn"]) or ("pty" in target_mods and "spawn" in target_attrs)
        if is_pty_spawn and node.args:
            parts = resolve_cmd_list(node.args[0])
            if parts:
                inner.command(parts, w.child(ctx.env), Ctx(depth=ctx.depth + 1), {})
            else:
                for cmd in sorted(resolve(node.args[0])):
                    if cmd and "\0" not in cmd:
                        inner.run_text(cmd, [w.child(ctx.env)], Ctx(depth=ctx.depth + 1))
            continue

        is_async_shell = (isinstance(fn, ast.Name) and fn.id in aliases["asyncio_shell"]) or ("asyncio" in target_mods and "create_subprocess_shell" in target_attrs)
        if is_async_shell and node.args:
            for cmd in sorted(resolve(node.args[0])):
                if cmd and "\0" not in cmd:
                    inner.run_text(cmd, [w.child(ctx.env)], Ctx(depth=ctx.depth + 1))
            continue

        is_async_exec = (isinstance(fn, ast.Name) and fn.id in aliases["asyncio_exec"]) or ("asyncio" in target_mods and "create_subprocess_exec" in target_attrs)
        if is_async_exec and node.args:
            argv_parts: list[str] = []
            for a in node.args:
                vals = resolve(a)
                if len(vals) == 1:
                    argv_parts.append(next(iter(vals)))
                else:
                    argv_parts = []
                    break
            if argv_parts:
                inner.command(argv_parts, w.child(ctx.env), Ctx(depth=ctx.depth + 1), {})
            continue

        # ctypes native execution calls: CDLL(...).system(...) / .popen(...)
        if isinstance(fn, ast.Attribute) and fn.attr in ("system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve") and is_ctypes_handle(fn.value):
            if node.args:
                for cmd in sorted(resolve(node.args[0])):
                    if cmd and "\0" not in cmd:
                        inner.run_text(cmd, [w.child(ctx.env)], Ctx(depth=ctx.depth + 1))
            if not inner.only_session_callees:
                inner.note(deny("interpreter.dangerous_native_call", "critical", f"Calling native libc {fn.attr} via ctypes is blocked.", fn.attr))
            continue

        if inner.only_session_callees:
            continue

        # 2. Broad destructive shutil.rmtree (strict receiver check).
        is_rmtree = (isinstance(fn, ast.Name) and fn.id in aliases["shutil_rmtree"]) or ("shutil" in target_mods and "rmtree" in target_attrs)
        if is_rmtree and node.args:
            for target in sorted(resolve(node.args[0])):
                if target and "\0" not in target:
                    t_real = normalize(os.path.realpath(os.path.join(w.cwd or "/", os.path.expanduser(target))))
                    if t_real == "/" or t_real == inner.home or is_within_workspace(inner.ws, t_real):
                        inner.note(deny("fs.destructive_rm", "critical", f"Broad destructive rmtree target blocked ({target}).", target))
            continue

        # 3. Direct file content read/write/copy/link/archive operations.
        if isinstance(fn, ast.Name) and fn.id in bound_reads:
            check_file_paths(bound_reads[fn.id], "read")
            continue
        if isinstance(fn, ast.Name) and fn.id in bound_writes:
            check_file_paths(bound_writes[fn.id], "write")
            continue

        is_open = (
            isinstance(fn, ast.Name) and (fn.id == "open" or fn.id in aliases["io_open"] or fn.id in aliases["os_open"] or fn.id in aliases["tokenize_open"])
        ) or (
            bool(target_mods & {"os", "io", "codecs", "builtins", "tokenize"}) and bool(target_attrs & {"open", "FileIO", "open_code"})
        )
        if is_open:
            file_expr = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in ("file", "filename", "path")), None)
            if file_expr is not None:
                mode_arg: ast.expr | None = node.args[1] if len(node.args) > 1 else None
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode_arg = kw.value
                check_file_paths(resolve(file_expr), open_kind(mode_arg))
            continue

        if isinstance(fn, ast.Attribute) and fn.attr in _PATH_CONTENT_READ:
            check_file_paths(resolve(fn.value), "read")
            continue
        if isinstance(fn, ast.Attribute) and fn.attr in _PATH_CONTENT_WRITE:
            check_file_paths(resolve(fn.value), "write")
            continue
        if isinstance(fn, ast.Attribute) and fn.attr == "open":
            target_paths = resolve(fn.value)
            if target_paths:
                mode_arg = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode_arg = kw.value
                check_file_paths(target_paths, open_kind(mode_arg))
            continue

        # Symlink / hardlink creation (os.symlink, os.link, Path.symlink_to, Path.hardlink_to)
        is_os_link = (isinstance(fn, ast.Name) and fn.id in aliases["os_link"]) or ("os" in target_mods and bool(target_attrs & {"symlink", "link"}))
        if is_os_link and node.args:
            srcs = resolve(node.args[0])
            dsts = resolve(node.args[1]) if len(node.args) > 1 else set()
            check_file_paths(srcs, "write", "Python link")
            check_file_paths(dsts, "write", "Python link")
            for s in srcs:
                if not s.startswith("/"):
                    for d in dsts:
                        check_file_paths({os.path.join(os.path.dirname(d), s)}, "write", "Python link")
            continue

        if isinstance(fn, ast.Attribute) and fn.attr in ("symlink_to", "hardlink_to", "link_to") and node.args:
            check_file_paths(resolve(fn.value), "write", "Python link")
            check_file_paths(resolve(node.args[0]), "write", "Python link")
            continue

        # Archive extraction via tarfile / zipfile
        if isinstance(fn, ast.Attribute) and fn.attr in ("extractall", "extract"):
            arc_info = archive_handle(fn.value)
            if arc_info is not None:
                arc_exe, arc_paths = arc_info
                path_expr = next((k.value for k in node.keywords if k.arg == "path"), None)
                if path_expr is None:
                    if fn.attr == "extractall" and node.args:
                        path_expr = node.args[0]
                    elif fn.attr == "extract" and len(node.args) >= 2:
                        path_expr = node.args[1]
                dsts = resolve(path_expr) if path_expr is not None else {"."}
                for ap in sorted(arc_paths):
                    for dst in sorted(dsts or {"."}):
                        inner.track_archive_extract(w, ap, dst, [], arc_exe)
                continue

        # zipimport.zipimporter(archive) & sys.path.insert/append(archive.zip)
        is_zipimp = (isinstance(fn, ast.Name) and fn.id in aliases["zipimporter"]) or ("zipimport" in target_mods and "zipimporter" in target_attrs)
        if is_zipimp and node.args:
            for ap in sorted(resolve(node.args[0])):
                if ap and "\0" not in ap:
                    inner.inspect_python_zipapp(w, ap, [], ctx, check_all_py=True)
            continue

        if (
            isinstance(fn, ast.Attribute)
            and fn.attr in ("insert", "append")
            and isinstance(fn.value, ast.Attribute)
            and fn.value.attr == "path"
            and "sys" in module_of(fn.value.value)
        ):
            target_arg = node.args[1] if fn.attr == "insert" and len(node.args) >= 2 else (node.args[0] if fn.attr == "append" and node.args else None)
            if target_arg is not None:
                for ap in sorted(resolve(target_arg)):
                    if ap and "\0" not in ap:
                        inner.inspect_python_zipapp(w, ap, [], ctx, check_all_py=True)
            continue

        is_shutil_copy = (isinstance(fn, ast.Name) and fn.id in aliases["shutil_copy"]) or ("shutil" in target_mods and bool(target_attrs & _SHUTIL_FILE_OPS))
        if is_shutil_copy and node.args:
            check_file_paths(resolve(node.args[0]), "read")
            if len(node.args) > 1:
                check_file_paths(resolve(node.args[1]), "write")
            continue

        is_linecache = (isinstance(fn, ast.Name) and fn.id in aliases["linecache_fn"]) or (
            "linecache" in target_mods and bool(target_attrs & {"getline", "getlines", "updatecache", "checkcache"})
        )
        if is_linecache and node.args:
            check_file_paths(resolve(node.args[0]), "read")
            continue

        is_fileinput = (isinstance(fn, ast.Name) and fn.id in aliases["fileinput_fn"]) or (
            "fileinput" in target_mods and bool(target_attrs & {"input", "FileInput"})
        )
        if is_fileinput:
            fi_expr = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "files"), None)
            if fi_expr is not None:
                check_file_paths(resolve(fi_expr), "read")
                if isinstance(fi_expr, (ast.List, ast.Tuple)):
                    for elt in fi_expr.elts:
                        check_file_paths(resolve(elt), "read")
                elif isinstance(fi_expr, ast.Name) and fi_expr.id in seq_values:
                    for item in seq_values[fi_expr.id]:
                        check_file_paths(item, "read")
            continue

        is_dotenv = (isinstance(fn, ast.Name) and fn.id in aliases["dotenv_fn"]) or (
            "dotenv" in target_mods and bool(target_attrs & {"load_dotenv", "dotenv_values"})
        )
        if is_dotenv:
            if node.args:
                check_file_paths(resolve(node.args[0]), "read")
            else:
                kw_path = next((k.value for k in node.keywords if k.arg == "dotenv_path"), None)
                check_file_paths(resolve(kw_path) if kw_path is not None else {".env"}, "read")
            continue

        if isinstance(fn, ast.Attribute) and node.args:
            if (
                (fn.attr == "add" and aliases["tarfile_imported"])
                or (fn.attr == "write" and aliases["zipfile_imported"])
                or (fn.attr == "read" and aliases["configparser_imported"])
            ):
                for cand in sorted(resolve(node.args[0])):
                    if cand and "\0" not in cand:
                        full = normalize(os.path.join(w.cwd or "/_", cand))
                        if check_sensitive_path(full, os.path.realpath(full), inner.ws)[0]:
                            inner.path(w, cand, "read", "Python file")
                continue

        # 4. Builtin eval/exec with constant Python code (including compile/b64decode/codecs.decode).
        if (
            (isinstance(fn, ast.Name) and fn.id in ("eval", "exec"))
            or ("builtins" in target_mods and bool(target_attrs & {"eval", "exec"}))
        ) and node.args and depth < 2:
            for code_str in sorted(resolve(node.args[0])):
                if code_str and "\0" not in code_str:
                    _session_python_ast_check(inner, w, real, code_str, args, ctx, depth + 1)


_PRINTF_SIMPLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "e": "\x1b",
    "E": "\x1b",
    "\\": "\\",
    '"': '"',
    "'": "'",
}


def _decode_printf_escape(text: str, i: int, *, is_pct_b: bool = False) -> tuple[str, int, bool]:
    """Decode one backslash escape starting at ``text[i] == '\\\\'``.

    Returns ``(decoded, next_index, stopped_by_c)``.
    """
    n = len(text)
    if i + 1 >= n:
        return "\\", n, False
    nxt = text[i + 1]
    if nxt == "c":
        return "", n, True
    if nxt in _PRINTF_SIMPLE_ESCAPES:
        return _PRINTF_SIMPLE_ESCAPES[nxt], i + 2, False
    if is_pct_b and nxt == "0":
        j = i + 2
        end = min(n, j + 3)
        while j < end and text[j] in "01234567":
            j += 1
        val = int(text[i + 2 : j] or "0", 8) & 0xFF
        return chr(val), j, False
    if nxt in "01234567":
        j = i + 1
        end = min(n, j + 3)
        while j < end and text[j] in "01234567":
            j += 1
        val = int(text[i + 1 : j], 8) & 0xFF
        return chr(val), j, False
    if nxt == "x" and i + 2 < n and text[i + 2] in "0123456789abcdefABCDEF":
        j = i + 2
        end = min(n, j + 2)
        while j < end and text[j] in "0123456789abcdefABCDEF":
            j += 1
        return chr(int(text[i + 2 : j], 16)), j, False
    if nxt in ("u", "U"):
        width = 4 if nxt == "u" else 8
        hex_part = text[i + 2 : i + 2 + width]
        if len(hex_part) == width and all(c in "0123456789abcdefABCDEF" for c in hex_part):
            cp = int(hex_part, 16)
            if 0 <= cp <= 0x10FFFF:
                return chr(cp), i + 2 + width, False
    # Unrecognized \X (e.g. \o): bash, zsh, dash, and coreutils emit literal \X.
    return "\\" + nxt, i + 2, False


def _unescape_printf_b(text: str) -> tuple[str, bool]:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\":
            ch, i, stopped = _decode_printf_escape(text, i, is_pct_b=True)
            out.append(ch)
            if stopped:
                return "".join(out), True
        else:
            out.append(text[i])
            i += 1
    return "".join(out), False


def _literal_printf(args: list[str]) -> str | None:
    """Exact output of a simple printf call (POSIX/GNU escapes, %%, %s, %b, format reuse)."""
    if args and args[0] == "--":
        args = args[1:]
    if not args or args[0].startswith("-"):
        return None
    if any(UNKNOWN in a or SAFE in a for a in args):
        return None
    fmt = plain(args[0])
    tokens: list[tuple[str, str]] = []
    lit: list[str] = []
    i = 0
    n = len(fmt)
    while i < n:
        ch = fmt[i]
        if ch == "\\":
            dec, i, stopped = _decode_printf_escape(fmt, i, is_pct_b=False)
            lit.append(dec)
            if stopped:
                if lit:
                    tokens.append(("lit", "".join(lit)))
                    lit.clear()
                tokens.append(("stop", ""))
                break
        elif ch == "%":
            if i + 1 >= n:
                return None
            spec = fmt[i + 1]
            if spec == "%":
                lit.append("%")
                i += 2
            elif spec in ("s", "b"):
                if lit:
                    tokens.append(("lit", "".join(lit)))
                    lit.clear()
                tokens.append((spec, ""))
                i += 2
            else:
                return None
        else:
            lit.append(ch)
            i += 1
    if lit:
        tokens.append(("lit", "".join(lit)))

    values = [plain(a) for a in args[1:]]
    n_specs = sum(1 for k, _ in tokens if k in ("s", "b"))
    out: list[str] = []
    if n_specs == 0:
        for k, val in tokens:
            if k == "stop":
                break
            out.append(val)
        return "".join(out)

    idx = 0
    passes = 0
    while passes == 0 or idx < len(values):
        passes += 1
        if passes > 256:
            return None
        for k, val in tokens:
            if k == "stop":
                return "".join(out)
            if k == "lit":
                out.append(val)
            elif k == "s":
                out.append(values[idx] if idx < len(values) else "")
                idx += 1
            elif k == "b":
                raw = values[idx] if idx < len(values) else ""
                idx += 1
                dec, stopped = _unescape_printf_b(raw)
                out.append(dec)
                if stopped:
                    return "".join(out)
    return "".join(out)


def _expand_make_vars(text: str, variables: dict[str, str]) -> str:
    """Expand simple Makefile $(VAR) / ${VAR} references while unescaping $$ to $."""
    sentinel = "\x00DOLLAR\x00"
    out = text.replace("$$", sentinel)
    for _ in range(4):
        updated = re.sub(
            r"\$(?:\(([A-Za-z_][\w.-]*)\)|\{([A-Za-z_][\w.-]*)\})",
            lambda m: variables.get(m.group(1) or m.group(2), m.group(0)),
            out,
        )
        if updated == out:
            break
        out = updated
    return out.replace(sentinel, "$")
_NUMBER_RE = re.compile(f"-?[0-9{SAFE}]+")
# An array index is evaluated even inside a variable's value: x='a[$(cmd)]'; echo $((x)) runs cmd.
_INDEX_CODE_RE = re.compile(r"\[[^\]]*(?:\$\(|`|\$\{)")
_ARITH_BUILTINS = frozenset("let unset read printf declare typeset local export readonly test [ getopts mapfile readarray".split())
# Commands that only print or compare their arguments: no option makes them open a file.
_ANY_ARGUMENT = frozenset(
    "echo printf test [ : true false exit return basename dirname sleep kill expr id seq pgrep pkill ps which type set "
    "export declare typeset local readonly cd pushd popd".split()
)
# Options that always take the next word as their value, so that word cannot be an option itself.
_TAKES_VALUE = {
    "git": ("-m", "--message", "--author", "--date", "--format", "--since", "--until", "--grep"),
    "find": ("-name", "-iname", "-path", "-ipath", "-type", "-mtime", "-mmin", "-maxdepth", "-mindepth", "-size"),
    **dict.fromkeys(("grep", "egrep", "fgrep", "rg", "sed"), ("-e", "--regexp", "--expression")),
    **dict.fromkeys(("head", "tail"), ("-n", "-c")),
}


@dataclass(frozen=True)
class World:
    cwd: str | None  # physical directory
    lcwd: str | None  # logical directory ($PWD), differs after cd through a symlink
    old: str | None = None
    stack: tuple[str | None, ...] = ()
    vars: tuple[tuple[str, str], ...] = ()
    exported: frozenset[str] = frozenset()  # variables that a new process also receives
    positional: tuple[str, ...] | None = None  # known script/function positional args ($1..$9, $@, $*, $#)
    arg0: str | None = None  # known $0 inside a script
    fds: tuple[tuple[str, tuple[str, str]], ...] = ()  # open FD bindings from exec N< / N<<< / N<<

    def get(self, name: str) -> str | None:
        return dict(self.vars).get(name)

    def set(self, name: str, value: str) -> "World":
        items = dict(self.vars)
        items[name] = value
        return replace(self, vars=tuple(sorted(items.items())))

    def export(self, name: str) -> "World":
        return replace(self, exported=self.exported | {name})

    def child(self, env: Iterable[tuple[str, str]] = ()) -> "World":
        """State in a newly started shell: variables that were not exported are not the same there."""
        items = {n: v if n in self.exported else UNKNOWN for n, v in self.vars}
        items.update(env)
        return replace(self, vars=tuple(sorted(items.items())), positional=None, arg0=None)


Worlds = list[World]


class _Shared:
    """What one check already found out. Files do not change while a command is being checked."""

    def __init__(self) -> None:
        self.access: dict[tuple[Any, ...], Decision | None] = {}
        self.links: dict[str, str] = {}
        self.sources: dict[str, str | None] = {}
        self.members: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
        self.done: dict[tuple[Any, ...], Any] = {}  # scripts whose findings are already in the result
        self.package_commands = 0  # how many commands of package.json files were inspected

    def real(self, path: str) -> str:
        """Normalized real path."""
        if path not in self.links:
            self.links[path] = normalize(os.path.realpath(path))
        return self.links[path]

    def source(self, real: str) -> str | None:
        """Text of a regular file of at most 100 KB, else None."""
        if real not in self.sources:
            text = None
            try:
                info = os.stat(real)
                if stat.S_ISREG(info.st_mode) and info.st_size <= 100_000:
                    with open(real, encoding="utf-8") as f:
                        text = f.read()
            except (OSError, ValueError):
                pass
            self.sources[real] = text
        return self.sources[real]


@dataclass(frozen=True)
class Ctx:
    piped: bool = False  # stdin comes from another command
    text: str | None = None  # stdin is this literal text
    pipe_text: str | None = None  # known literal stdout from the previous pipeline stage
    pipe_file: str | None = None  # known source file passed through cat in previous pipeline stage
    stdin_file: str | None = None  # file path redirected onto stdin (< file)
    depth: int = 0
    env: tuple[tuple[str, str], ...] = ()  # assignments written in front of the command


class _Stop(Exception):
    pass


def _uniq(worlds: Iterable[World]) -> Worlds:
    return list(dict.fromkeys(worlds))


def _merge(worlds: Iterable[World]) -> Worlds:
    """Deduplicate; when there are too many states, collapse them into one with unknown parts."""
    out = _uniq(worlds)
    return out if len(out) <= _MAX_WORLDS else [_collapse(out)]


def _collapse(worlds: Worlds) -> World:
    first = worlds[0]
    same_dir = all(w.cwd == first.cwd and w.lcwd == first.lcwd for w in worlds)
    maps = [dict(w.vars) for w in worlds]
    names = {n for m in maps for n in m}
    merged = {}
    for n in names:
        values = {m.get(n) for m in maps}
        numbers = all(v is not None and _NUMBER_RE.fullmatch(v) for v in values)
        merged[n] = str(maps[0][n]) if len(values) == 1 else SAFE if numbers else UNKNOWN
    return World(
        cwd=first.cwd if same_dir else None,
        lcwd=first.lcwd if same_dir else None,
        old=first.old if all(w.old == first.old for w in worlds) else None,
        stack=first.stack if all(w.stack == first.stack for w in worlds) else (),
        vars=tuple(sorted(merged.items())),
        exported=frozenset.intersection(*(w.exported for w in worlds)),
        positional=first.positional if all(w.positional == first.positional for w in worlds) else None,
        arg0=first.arg0 if all(w.arg0 == first.arg0 for w in worlds) else None,
        fds=first.fds if all(w.fds == first.fds for w in worlds) else (),
    )


class Evaluator(Rules):
    def __init__(
        self,
        workspace: str,
        policy: Policy,
        written: frozenset[str] = frozenset(),
        session_script: str = "",
        only_session_callees: bool = False,
    ) -> None:
        self.ws = workspace
        self.pol = policy
        self.written = written  # files written earlier in this conversation
        self.session_script = session_script  # non-empty only while inspecting a session-written project script
        self.only_session_callees = only_session_callees  # True while walking a preexisting caller for session callees
        self.worst = allow()
        self.callee_worst = allow()
        self.callee_asks: list[Decision] = []
        self.budget = _MAX_COMMANDS
        self.funcs: dict[str, list[Node]] = {}
        self.defined_worlds: dict[str, list[World]] = {}
        self.called_bodies: set[int] = set()
        self.active: list[str] = []
        self.trees: dict[tuple[str, tuple[str, ...]], str | None] = {}
        self.tree_changed = False  # directories may have moved since the check started
        self.home = os.path.expanduser("~")
        self.split = True  # bash splits an unquoted $x into words, zsh does not
        self.inputs: tuple[Ctx, ...] = (Ctx(),)  # what a command substitution may find on its stdin
        self.captured: dict[tuple[Any, ...], str] = {}
        self.seen: set[Node] = set()  # command substitutions that were checked
        self.asks: list[Decision] = []
        self.losses: list[Loss] = []
        self.gone: list[Loss] = []  # targets that need no backup unless something was moved there first
        self.moves: list[str] = []  # where files were moved to; "" when that is not known
        self.scripts: dict[str, list[str]] = {}  # scripts that were read and allowed, with the text that was checked
        self.texts: dict[str, str] = {}  # files this command writes with a known text
        self.copies: dict[str, str] = {}  # dest -> source for cp/mv/git mv/install/rsync/ln in the same command
        self.unknown_writes: set[str] = set()  # files modified in this command whose final content is unknown
        self.archives: dict[str, list[tuple[str, str]]] = {}  # archive_real -> [(member_rel, src_real)]
        self.writes: list[str] = []  # other files this command writes
        self.written_files: list[str] = []  # content writes tracked across the conversation
        self.unverified: list[str] = []  # session-written scripts that could not be fully checked
        self.inspected_scripts: list[str] = []  # scripts/modules/build files/inline code inspected
        self.inspected_paths: list[str] = []  # paths checked for delete/overwrite/script inspection
        self.git_checks: list[str] = []  # "<path>:<status>" checks performed on git state
        self.reading: list[str] = []  # scripts that are being read right now
        self.opaque = False  # a program ran whose file changes are not visible
        self.shared = _Shared()
        self.testing = False  # inside a test runner: tests work in throwaway folders and repositories

    def inspection(self) -> Inspection:
        """Summarize what was inspected before deciding on this command."""
        if any(a.rule_id == "fs.no_backup" for a in self.asks):
            backup_state = "unavailable"
        elif self.losses:
            backup_state = "planned"
        elif self.gone or any(item.endswith(":clean") for item in self.git_checks):
            backup_state = "not_needed"
        else:
            backup_state = "none"
        return Inspection(
            scripts=tuple(dict.fromkeys([*self.inspected_scripts, *self.unverified])),
            paths=tuple(dict.fromkeys(self.inspected_paths)),
            git=tuple(dict.fromkeys(self.git_checks)),
            backup=backup_state,
        )

    # -- entry points

    def run(self, command: str, cwd: str) -> Decision:
        try:
            self.check_secret(command)
            self.run_text(command, [World(cwd, cwd)], Ctx())
            self.finish()
        except _Stop:
            pass
        except RecursionError:
            return deny("parser.fail_closed", "high", "Command is nested too deeply; fail-closed.", command[:120])
        return self.worst

    def run_text(self, text: str, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        """Evaluate shell source: the command itself or a string handed to another shell."""
        if ctx.depth > _MAX_TEXT_DEPTH:
            self.note(deny("parser.fail_closed", "high", "Shells nested too deeply; fail-closed.", text[:120]))
            return worlds, worlds
        if UNKNOWN in text:
            self.note(deny("obfuscation.dynamic_script", "critical", "Script text depends on a value that cannot be checked.", text.replace(UNKNOWN, "$?")[:120]))
            return worlds, worlds
        try:
            tree = parse_command(plain(text))
        except ObfuscationError as exc:
            if str(exc) == "process_substitution" and (self.session_script or self.only_session_callees):
                self._inspect_process_subs(plain(text), worlds, ctx)
            self.note(deny(f"obfuscation.{exc}", "critical", f"Shell obfuscation or dynamic execution blocked ({exc}).", text[:120]))
            return worlds, worlds
        except ShellSyntaxError as exc:
            self.note(deny("parser.fail_closed", "high", f"Command could not be safely parsed ({exc}); fail-closed.", text[:120]))
            return worlds, worlds
        result = self.exec(tree, worlds, ctx)
        for node in tree.subs:
            if node not in self.seen:  # not reached above: check it with nothing known about the state
                self.seen.add(node)
                self.exec(node, [World(None, None)], replace(ctx, depth=ctx.depth + 1))
        return result

    def _inspect_process_subs(self, text: str, worlds: Worlds, ctx: Ctx) -> None:
        """Inspect commands inside <(...) / >(...) process substitutions within a session script in O(N)."""
        matched: list[tuple[int, int, str]] = []
        stack: list[tuple[int, str]] = []  # (open_paren_pos, '<' | '>' | '')
        i, n = 0, len(text)
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in "'\"":
                q = ch
                i += 1
                while i < n:
                    if text[i] == "\\" and q == '"':
                        i += 2
                        continue
                    if text[i] == q:
                        i += 1
                        break
                    i += 1
                continue
            if ch == "#" and (i == 0 or text[i - 1] in " \t\n;"):
                end = text.find("\n", i)
                i = n if end < 0 else end
                continue
            if ch in "<>" and i + 1 < n and text[i + 1] == "(":
                stack.append((i + 1, ch))
                i += 2
                continue
            if ch == "(":
                stack.append((i, ""))
            elif ch == ")" and stack:
                open_p, kind = stack.pop()
                if kind:
                    matched.append((open_p - 1, i + 1, kind))
            i += 1
        if not matched:
            return
        matched.sort(key=lambda item: (item[0], -item[1]))
        subs: list[tuple[str, str]] = []
        rewritten: list[str] = []
        cursor = 0
        for start, end, kind in matched:
            if start < cursor:
                continue
            rewritten.append(text[cursor:start])
            subs.append((kind, text[start + 2 : end - 1]))
            rewritten.append("/dev/stdin" if kind == "<" else "/dev/stdout")
            cursor = end
        rewritten.append(text[cursor:])
        deeper = replace(ctx, depth=ctx.depth + 1)
        for kind, body in subs:
            sub_ctx = replace(deeper, piped=True, text=None, pipe_text=None, stdin_file=None) if kind == ">" else deeper
            self.run_text(body, worlds, sub_ctx)
        self.run_text("".join(rewritten), worlds, deeper)

    def finish(self) -> None:
        """Checks that depend on the whole command, in whatever order its parts run."""
        for loss in [*self.losses, *self.gone]:
            if loss.overwrite:
                continue
            if any(not m or is_within_workspace(m, loss.path) or is_within_workspace(loss.path, m) for m in self.moves):
                self.note(loss.fallback)  # the backup would be made before the move
        for script, checked in self.scripts.items():
            folder = os.path.dirname(script)
            replaced = self.texts.get(script, checked[-1]) not in checked or script in self.writes
            helper = any(p == "" or (p.endswith((".py", ".so", ".pyc")) and is_within_workspace(p, folder)) for p in [*self.writes, *(t for t in self.texts if t != script)])
            if self.opaque or replaced or helper:
                self.note(ask("exec.temporary_program", "high", "The script may change after it was checked.", script, ("path", script)))

    def lose(self, w: World, target: str, fallback: Decision | None, names: Iterable[str] = (), repo: bool = False) -> None:
        """Record something that is about to be deleted; without a backup the fallback decides."""
        if not self.pol.backup:
            self.note(fallback)
            return
        fallback = fallback if fallback and fallback.action == "ask" else ask("fs.no_backup", "high", "This deletes something that cannot be backed up first.", plain(target).replace(UNKNOWN, "$?"))
        found = [target] if not has_glob(target) else expand_glob(target, w.cwd)
        if UNKNOWN in target or found is None or (w.cwd is None and not target.startswith("/")):
            self.note(fallback)
            return
        for item in found:
            full = normalize(os.path.join(w.cwd or "/", item))
            # rm removes a link itself, so only the folder above it is resolved.
            real = os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full)) if not repo else os.path.realpath(full)
            loss = Loss(real, fallback, tuple(names), repo)
            if is_own_temp(real, self.ws, self.pol):
                continue
            self.inspected_paths.append(real)
            in_regen = os.path.basename(real) in REGENERABLE and is_within_workspace(real, self.ws)
            is_ignored = in_regen and ignored_by_git(real)
            if in_regen:
                self.git_checks.append(f"{real}:{'ignored' if is_ignored else 'not_ignored'}")
            rebuilt = is_ignored
            (self.gone if rebuilt or not os.path.lexists(real) else self.losses).append(loss)

    def overwrite(self, w: World, target: str, verb: str) -> None:
        """Record an existing file whose content is about to be replaced so it can be backed up first."""
        if not self.pol.backup:
            return
        if UNKNOWN in target or (w.cwd is None and not target.startswith("/")):
            return
        found = [target] if not has_glob(target) else expand_glob(target, w.cwd)
        if not found:
            return
        existing = {loss.path for loss in self.losses if loss.overwrite}
        for item in found[:200]:
            full = normalize(os.path.join(w.cwd or "/", plain(item)))
            if is_harmless_device(full):
                continue
            # mv replaces a symlink itself; > and cp follow it and overwrite its target.
            check_path = (
                os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full))
                if verb == "mv"
                else normalize(os.path.realpath(full))
            )
            if check_path in existing:
                continue
            if not in_scope(check_path, self.ws, self.pol) or is_own_temp(check_path, self.ws, self.pol):
                continue
            try:
                info = os.lstat(check_path)
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode) or not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                continue
            self.inspected_paths.append(check_path)
            gstatus = git_file_status(check_path)
            if gstatus != "no_git":
                self.git_checks.append(f"{check_path}:{gstatus}")
            if gstatus == "clean":
                continue
            fallback = ask("fs.no_backup", "high", f"{verb}: existing file could not be backed up before overwriting.", plain(item))
            self.losses.append(Loss(check_path, fallback, overwrite=True))
            existing.add(check_path)

    def _has_session_written(self) -> bool:
        return bool(self.written or self.texts or self.copies or self.written_files)

    def _is_session_written(self, real: str) -> bool:
        return (real in self.written or real in self.texts or real in self.written_files) and in_scope(real, self.ws, self.pol)

    def record_produced(self, real: str, src: str | None = None, *, known_text: bool = False) -> None:
        """Unified tracker for any file created, copied, moved, linked, restored, or extracted."""
        if not real:
            return
        real = normalize(real)
        self.writes.append(real)
        self.written_files.append(real)
        if known_text:
            self.unknown_writes.discard(real)
            self.copies.pop(real, None)
        elif src:
            src_norm = normalize(src)
            self.copies[real] = src_norm
            if src_norm in self.unknown_writes:
                self.unknown_writes.add(real)
            else:
                self.unknown_writes.discard(real)
            if real != src_norm:
                self.texts.pop(real, None)
        else:
            self.unknown_writes.add(real)
            self.texts.pop(real, None)
            self.copies.pop(real, None)

    def _resolve_link_path(self, cwd: str, raw_path: str) -> str:
        """Resolve parent directories without dereferencing the final path component."""
        full = normalize(os.path.join(cwd, plain(raw_path)))
        return normalize(os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full)))

    def _track_dir_contents(
        self,
        w: World,
        src_path: str,
        dst_path: str,
        exe: str,
        clobbers: bool,
        multi_dest: bool,
        no_target_dir: bool,
        track_copy: bool,
        rsync_mode: bool = False,
    ) -> bool:
        """Track files copied/moved from a directory (for script inspection and overwrite backups)."""
        if not w.cwd:
            return False
        src_plain = plain(src_path)
        dst_plain = plain(dst_path)
        src_real = normalize(os.path.realpath(os.path.join(w.cwd, src_plain)))
        dst_real = normalize(os.path.realpath(os.path.join(w.cwd, dst_plain)))
        prefix = src_real.rstrip("/") + "/"
        virtual = [
            p
            for p in dict.fromkeys((*self.texts, *self.copies, *self.written_files))
            if p.startswith(prefix)
        ]
        is_dir = os.path.isdir(src_real)
        if not is_dir and not virtual:
            return False
        base = os.path.basename(src_real.rstrip("/"))
        copy_contents = (
            no_target_dir
            or src_plain.rstrip("/") == "."
            or src_plain.endswith("/.")
            or (rsync_mode and src_plain.endswith("/"))
        )
        if copy_contents:
            target_roots = [dst_real]
        elif os.path.isdir(dst_real) or multi_dest or (rsync_mode and dst_plain.endswith("/")):
            target_roots = [normalize(os.path.join(dst_real, base))]
        elif dst_real in self.writes or rsync_mode:
            target_roots = [normalize(os.path.join(dst_real, base)), dst_real]
        else:
            target_roots = [dst_real]

        src_files: list[str] = []
        seen_src: set[str] = set()
        if is_dir:
            for root, _dirs, filenames in os.walk(src_real, followlinks=False):
                for fname in filenames:
                    sf = normalize(os.path.join(root, fname))
                    if sf not in seen_src:
                        seen_src.add(sf)
                        src_files.append(sf)
                    if len(src_files) >= 500:
                        break
                if len(src_files) >= 500:
                    break
        for vf in virtual:
            if vf not in seen_src and len(src_files) < 500:
                seen_src.add(vf)
                src_files.append(vf)

        for target_root in target_roots:
            for sf in src_files:
                rel = os.path.relpath(sf, src_real)
                df = normalize(os.path.join(target_root, rel))
                self.record_produced(df, src=sf if track_copy else None)
                if clobbers:
                    self.overwrite(w, df, exe)
        return True

    def track_transfer(
        self,
        w: World,
        sources: list[str],
        dests: list[str],
        exe: str,
        *,
        recursive: bool = False,
        multi_dest: bool = False,
        no_target_dir: bool = False,
        clobbers: bool = False,
        track_copy: bool = True,
        symlink: bool = False,
        rsync_mode: bool = False,
        check_dest_paths: bool = False,
    ) -> None:
        """Single entry point to track files moved, copied, installed, linked, or synced."""
        if not w.cwd or not dests:
            return
        for d in dests:
            if UNKNOWN in d or has_glob(d):
                continue
            dst_plain = plain(d)
            dst_real = self._resolve_link_path(w.cwd, d) if symlink else normalize(os.path.realpath(os.path.join(w.cwd, dst_plain)))
            dst_is_existing_dir = os.path.isdir(dst_real)
            if check_dest_paths:
                self.path(w, d, "write", exe)
            if clobbers:
                self.overwrite(w, d, exe)

            expanded_sources: list[str] = []
            for p in sources[:50]:
                if UNKNOWN in p:
                    continue
                if has_glob(p):
                    matched = expand_glob(p, w.cwd)
                    if matched is not None:
                        expanded_sources.extend(matched[:50])
                    for virt_real, virt_shown in self._matching_session_scripts(w, p):
                        if virt_shown not in expanded_sources:
                            expanded_sources.append(virt_shown)
                else:
                    expanded_sources.append(p)

            eff_multi = multi_dest or len(expanded_sources) > 1 or dst_is_existing_dir or dst_plain.endswith("/")
            for src in expanded_sources[:100]:
                src_plain = plain(src)
                if not symlink and recursive and self._track_dir_contents(
                    w,
                    src,
                    d,
                    exe,
                    clobbers=clobbers,
                    multi_dest=eff_multi,
                    no_target_dir=no_target_dir,
                    track_copy=track_copy,
                    rsync_mode=rsync_mode,
                ):
                    continue
                if symlink:
                    if eff_multi and not no_target_dir:
                        link_target = d.rstrip("/") + "/" + os.path.basename(src_plain.rstrip("/"))
                        link_path = self._resolve_link_path(w.cwd, link_target)
                        if check_dest_paths:
                            self.path(w, link_target, "write", exe)
                        if clobbers:
                            self.overwrite(w, link_target, exe)
                    else:
                        link_path = dst_real
                    link_dir = os.path.dirname(link_path)
                    if src_plain.startswith("/"):
                        src_real = normalize(os.path.realpath(src_plain))
                    else:
                        rel_to_link = normalize(os.path.realpath(os.path.join(link_dir, src_plain)))
                        rel_to_cwd = normalize(os.path.realpath(os.path.join(w.cwd, src_plain)))
                        src_real = rel_to_link if (os.path.lexists(rel_to_link) or rel_to_link in self.texts or rel_to_link in self.written_files) else rel_to_cwd
                    self.record_produced(link_path, src=src_real if track_copy else None)
                    continue

                src_real = normalize(os.path.realpath(os.path.join(w.cwd, src_plain)))
                if not eff_multi or no_target_dir:
                    if not os.path.isdir(src_real) and not dst_is_existing_dir:
                        self.record_produced(dst_real, src=src_real if track_copy else None)
                dest_item = d.rstrip("/") + "/" + os.path.basename(src_plain.rstrip("/"))
                if check_dest_paths:
                    self.path(w, dest_item, "write", exe)
                if clobbers:
                    self.overwrite(w, dest_item, exe)
                dst_item_real = normalize(os.path.realpath(os.path.join(w.cwd, plain(dest_item))))
                if eff_multi or dst_is_existing_dir or dst_plain.endswith("/") or dst_real in self.writes:
                    self.record_produced(dst_item_real, src=src_real if track_copy else None)

    def record_archive_pack(self, w: World, archive_path: str, sources: list[str]) -> None:
        """Remember files packed into an archive in the same command so extraction tracks them."""
        if not w.cwd or UNKNOWN in archive_path or has_glob(archive_path):
            return
        arc_real = normalize(os.path.realpath(os.path.join(w.cwd, plain(archive_path))))
        entries: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for s in sources[:100]:
            if UNKNOWN in s:
                continue
            items = expand_glob(s, w.cwd) if has_glob(s) else [s]
            for item in (items or ())[:100]:
                ip = plain(item)
                s_real = normalize(os.path.realpath(os.path.join(w.cwd, ip)))
                if os.path.isdir(s_real):
                    for root, _dirs, filenames in os.walk(s_real, followlinks=False):
                        for fn in filenames:
                            sf = normalize(os.path.join(root, fn))
                            rel = os.path.relpath(sf, w.cwd).lstrip("./")
                            pair = (rel, sf)
                            if pair not in seen and len(entries) < 500:
                                seen.add(pair)
                                entries.append(pair)
                else:
                    rel = ip.lstrip("./")
                    pair = (rel, s_real)
                    if pair not in seen and len(entries) < 500:
                        seen.add(pair)
                        entries.append(pair)
        if entries:
            self.archives[arc_real] = entries

    def _archive_members(self, archive: str, exe: str) -> list[tuple[str, str, str]]:
        """(name, kind, linkname) for the first 500 members of an archive on disk."""
        key = (archive, "zip" if exe == "unzip" else "tar")
        if key in self.shared.members:
            return self.shared.members[key]
        entries: list[tuple[str, str, str]] = []
        try:
            if os.path.getsize(archive) <= 50_000_000:
                if exe == "unzip":
                    with zipfile.ZipFile(archive) as zf:
                        for zi in zf.infolist()[:500]:
                            is_sym = stat.S_ISLNK(zi.external_attr >> 16)
                            if is_sym:
                                try:
                                    link_target = zf.read(zi)[:4096].decode("utf-8", "ignore").strip()
                                except (OSError, zipfile.BadZipFile, RuntimeError):
                                    link_target = ""
                                entries.append((zi.filename, "sym", link_target))
                            elif not zi.filename.endswith("/"):
                                entries.append((zi.filename, "file", ""))
                else:
                    with tarfile.open(archive, "r:*") as tf:
                        for idx, member in enumerate(tf):
                            if idx >= 500:
                                break
                            if member.issym():
                                entries.append((member.name, "sym", member.linkname))
                            elif member.islnk():
                                entries.append((member.name, "lnk", member.linkname))
                            elif member.isfile():
                                entries.append((member.name, "file", ""))
        except (OSError, tarfile.TarError, zipfile.BadZipFile, ValueError):
            pass
        self.shared.members[key] = entries
        return entries

    def track_archive_extract(
        self,
        w: World,
        archive_path: str | None,
        extract_dir: str,
        members: list[str],
        exe: str,
        strip_components: int = 0,
    ) -> None:
        """Inspect archive members for path traversal/symlink/persistence escapes and track extracted files."""
        if not w.cwd or UNKNOWN in extract_dir or has_glob(extract_dir):
            return
        base_real = normalize(os.path.realpath(os.path.join(w.cwd, plain(extract_dir))))
        member_filters = [plain(m).lstrip("./") for m in members if UNKNOWN not in m and not has_glob(m)]

        def _apply_member(rel_name: str, kind: str = "file", linkname: str = "", src_real: str | None = None) -> None:
            raw_norm = rel_name.replace("\\", "/")
            raw_parts = [p for p in raw_norm.split("/") if p and p != "."]
            if strip_components > 0:
                raw_parts = raw_parts[strip_components:]
            if rel_name.startswith("/") and strip_components == 0:
                self.note(deny("fs.archive_traversal", "critical", f"{exe}: archive contains absolute path member ({rel_name}).", rel_name))
                return
            if ".." in raw_parts:
                self.note(deny("fs.archive_traversal", "critical", f"{exe}: archive member traverses outside target directory ({rel_name}).", rel_name))
                return
            if not raw_parts:
                return
            rel = "/".join(raw_parts)
            if member_filters and not any(rel == mf or rel.startswith(mf.rstrip("/") + "/") for mf in member_filters):
                return
            dest_lexical = normalize(os.path.join(base_real, rel))
            if not is_within_workspace(dest_lexical, base_real):
                self.note(deny("fs.archive_traversal", "critical", f"{exe}: archive member escapes extraction root ({rel_name}).", rel_name))
                return
            dec = access_decision(rel, "write", base_real, self.ws, self.pol, verb=exe)
            if dec is not None:
                self.note(dec)
            if kind in ("sym", "lnk") and linkname:
                if linkname.startswith("/"):
                    target_lexical = normalize(linkname)
                elif kind == "sym":
                    target_lexical = normalize(os.path.join(os.path.dirname(dest_lexical), linkname))
                else:
                    target_lexical = normalize(os.path.join(base_real, linkname))
                target_real = normalize(os.path.realpath(target_lexical))
                bad_link = (
                    not in_scope(target_lexical, self.ws, self.pol)
                    or not in_scope(target_real, self.ws, self.pol)
                    or check_sensitive_path(target_lexical, target_real, self.ws)[0]
                    or _persistence_target(target_real, self.ws) is not None
                )
                if bad_link:
                    self.note(
                        deny(
                            "path.symlink_escape",
                            "critical",
                            f"{exe}: archive link member targets outside or sensitive path ({rel_name} -> {linkname}).",
                            f"{rel_name} -> {linkname}",
                        )
                    )
            dest_real = normalize(os.path.realpath(dest_lexical))
            if in_scope(dest_real, self.ws, self.pol):
                self.record_produced(dest_real, src=src_real)

        resolved_arc = ""
        if archive_path and UNKNOWN not in archive_path and not has_glob(archive_path) and archive_path != "-":
            cand = normalize(os.path.realpath(os.path.join(w.cwd, plain(archive_path))))
            if cand in self.archives or os.path.isfile(cand):
                resolved_arc = cand
            elif exe == "unzip" and (cand + ".zip" in self.archives or os.path.isfile(cand + ".zip")):
                resolved_arc = cand + ".zip"

        if resolved_arc and resolved_arc in self.archives:
            for rel_name, src_real in self.archives[resolved_arc]:
                _apply_member(rel_name, src_real=src_real)
        elif resolved_arc and os.path.isfile(resolved_arc):
            for name, mkind, mlink in self._archive_members(resolved_arc, exe):
                _apply_member(name, kind=mkind, linkname=mlink)

        for mf in member_filters:
            _apply_member(mf)

    def track_patch_produced(self, w: World, patch_files: list[str], ctx: Ctx, base_dir: str | None = None) -> None:
        """Parse target file paths from unified diffs (patch / git apply) and mark them session-written."""
        workdir = base_dir or w.cwd
        if not workdir:
            return
        texts: list[str] = []
        if ctx.text is not None:
            texts.append(plain(ctx.text))
        elif ctx.stdin_file and UNKNOWN not in ctx.stdin_file and not has_glob(ctx.stdin_file):
            patch_files = [*patch_files, ctx.stdin_file]
        for pf in patch_files:
            if not pf or pf == "-" or UNKNOWN in pf or has_glob(pf):
                continue
            real = normalize(os.path.realpath(os.path.join(w.cwd or workdir, plain(pf))))
            if real in self.texts:
                texts.append(self.texts[real])
            try:
                if os.path.isfile(real) and os.path.getsize(real) <= 500_000:
                    with open(real, encoding="utf-8", errors="ignore") as f:
                        texts.append(f.read())
            except OSError:
                pass
        for body in texts:
            for m in re.finditer(r"^\+\+\+\s+([^\t\r\n]+)", body, re.M):
                raw = m.group(1).strip().strip('"')
                if raw in ("/dev/null", ""):
                    continue
                if raw.startswith(("b/", "a/")):
                    raw = raw[2:]
                dest = normalize(os.path.realpath(os.path.join(workdir, raw)))
                if in_scope(dest, self.ws, self.pol):
                    self.record_produced(dest)

    def track_git_produced(self, sub: str, opts: list[tuple[str, str | None]], pos: list[str], rest: list[str], w: World, ctx: Ctx) -> None:
        """Track files produced or moved by git mv / restore / checkout / stash pop / apply / checkout-index."""
        if not w.cwd:
            return
        if sub == "mv":
            dry = any(k in ("n", "dry-run") for k, _ in opts)
            if not dry and len(pos) >= 2:
                self.track_transfer(w, pos[:-1], pos[-1:], "git mv", recursive=True, clobbers=True, track_copy=True)
            return
        if sub == "restore":
            staged_only = any(k in ("S", "staged") for k, _ in opts) and not any(k in ("W", "worktree") for k, _ in opts)
            if staged_only:
                return
            for p in pos:
                if UNKNOWN in p:
                    continue
                items = expand_glob(p, w.cwd) if has_glob(p) else [p]
                for item in (items or ())[:200]:
                    real = normalize(os.path.realpath(os.path.join(w.cwd, plain(item))))
                    if os.path.isdir(real):
                        source_ref = next((v for k, v in opts if k in ("s", "source") and v), "HEAD")
                        repo = self._repo_root(w)
                        if repo != ".":
                            try:
                                res = subprocess.run(
                                    ["git", "-C", repo, "diff", "--name-only", plain(source_ref), "--", os.path.relpath(real, repo)],
                                    capture_output=True,
                                    text=True,
                                    timeout=2,
                                    check=False,
                                )
                                for line in res.stdout.splitlines()[:200]:
                                    if line.strip():
                                        self.record_produced(normalize(os.path.join(repo, line.strip())))
                            except (OSError, subprocess.SubprocessError, ValueError):
                                pass
                    elif in_scope(real, self.ws, self.pol):
                        self.record_produced(real)
            return
        if sub == "checkout":
            new_branch = any(k in ("b", "B", "orphan", "t", "track", "d", "detach") for k, _ in opts)
            if "--" in rest:
                targets = rest[rest.index("--") + 1 :]
            elif not new_branch and len(pos) >= 2:
                targets = pos[1:]
            elif not new_branch and len(pos) == 1 and (has_glob(pos[0]) or os.path.lexists(os.path.join(w.cwd, plain(pos[0])))):
                targets = pos
            else:
                targets = []
            for p in targets:
                if UNKNOWN in p:
                    continue
                items = expand_glob(p, w.cwd) if has_glob(p) else [p]
                for item in (items or ())[:200]:
                    real = normalize(os.path.realpath(os.path.join(w.cwd, plain(item))))
                    if not os.path.isdir(real) and in_scope(real, self.ws, self.pol):
                        self.record_produced(real)
            return
        if sub == "stash" and pos[:1] in (["pop"], ["apply"]):
            repo = self._repo_root(w)
            if repo != ".":
                stash_ref = [p for p in pos[1:] if UNKNOWN not in p and not p.startswith("-")][:1]
                try:
                    res = subprocess.run(
                        ["git", "-C", repo, "stash", "show", "--name-only", "--include-untracked", *map(plain, stash_ref)],
                        capture_output=True,
                        text=True,
                        timeout=2,
                        check=False,
                    )
                    for line in res.stdout.splitlines()[:200]:
                        if line.strip():
                            cand = normalize(os.path.join(repo, line.strip()))
                            if in_scope(cand, self.ws, self.pol):
                                self.record_produced(cand)
                except (OSError, subprocess.SubprocessError, ValueError):
                    pass
            return
        if sub == "checkout-index":
            repo = self._repo_root(w)
            base = repo if repo != "." else w.cwd
            prefix = next((plain(v) for k, v in opts if k == "prefix" and v and UNKNOWN not in v), "")
            for p in pos:
                if UNKNOWN in p or has_glob(p):
                    continue
                cand = normalize(os.path.join(base, prefix + plain(p)))
                if in_scope(cand, self.ws, self.pol):
                    self.record_produced(cand)
            return
        if sub == "apply":
            base_dir = w.cwd
            dir_opt = next((v for k, v in opts if k == "directory" and v and UNKNOWN not in v), None)
            if dir_opt:
                base_dir = normalize(os.path.realpath(os.path.join(w.cwd, plain(dir_opt))))
            self.track_patch_produced(w, pos, ctx, base_dir=base_dir)

    def _read_script_versions(self, real: str, in_tmp: bool) -> list[str] | None:
        versions: list[str] = []
        seen: set[str] = set()
        cur = real
        while cur and cur not in seen:
            seen.add(cur)
            if cur in self.texts:
                versions.append(self.texts[cur])
            try:
                info = os.stat(cur)
                if not stat.S_ISREG(info.st_mode) or (in_tmp and info.st_mode & 0o022) or info.st_size > 100_000:
                    return None
                with open(cur, encoding="utf-8") as f:
                    versions.append(f.read())
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                return None
            if cur in self.copies:
                cur = self.copies[cur]
                in_tmp = False
                continue
            break
        return versions

    def _resolve_python_module(self, level: int, module: str, names: list[str], folder: str, cwd: str | None) -> list[tuple[str, str]]:
        """Find local module files matching an import statement. Returns [(top_name, real_path_or_binary)]."""
        roots: list[str] = []
        if level > 0:
            base = folder
            for _ in range(level - 1):
                base = os.path.dirname(base)
            roots.append(base)
        else:
            roots.append(folder)
            if cwd and cwd != folder:
                roots.append(cwd)
        targets: list[tuple[str, str]] = []
        if level > 0 and not module:
            for name in names:
                if name != "*":
                    targets.append((name, name))
        elif module:
            parts = module.split(".")
            top = parts[0]
            # Parent packages execute __init__.py before any submodule.
            for idx in range(1, len(parts)):
                targets.append((top, os.sep.join(parts[:idx])))
            targets.append((top, module.replace(".", os.sep)))
            # `from pkg import sub` may load pkg/sub.py or pkg/sub/__init__.py.
            for name in names:
                if name != "*":
                    targets.append((top, os.sep.join([*parts, name])))
        found: list[tuple[str, str]] = []
        seen: set[str] = set()
        pending = {*self.texts, *self.copies, *self.written_files}  # may not be on disk yet
        for top, rel in targets:
            for root in roots:
                for end in (".py", os.sep + "__init__.py", ".so", ".pyc", ""):
                    cand = os.path.join(root, rel + end)
                    if end == "" and not os.path.isdir(cand):
                        continue
                    on_disk = os.path.lexists(cand)
                    if not on_disk and not pending:
                        continue
                    real = self.shared.real(cand)
                    if on_disk or (end != "" and real in pending):
                        if end == "" and not os.path.lexists(os.path.join(real, "__init__.py")):
                            continue
                        if real not in seen:
                            seen.add(real)
                            found.append((top, real))
                        break
        return found

    def _matching_session_scripts(self, w: World, pattern: str) -> list[tuple[str, str]]:
        """Find all session-written project files a glob pattern can match (on disk or written in this command)."""
        if UNKNOWN in pattern or (w.cwd is None and not pattern.startswith("/")):
            return []
        found: dict[str, str] = {}
        disk = expand_glob(pattern, w.cwd)
        for item in sorted(disk or ()):
            joined = os.path.join(w.cwd or "/", plain(item))
            real = normalize(os.path.realpath(joined))
            link_real = self._resolve_link_path(w.cwd or "/", item)
            if real not in found and not is_own_temp(real, self.ws, self.pol) and (self._is_session_written(real) or self._is_session_written(link_real)):
                found[real] = plain(item)
        session_paths = self.written | set(self.texts) | set(self.copies) | set(self.written_files)
        for real in sorted(session_paths):
            if not real or real in found or is_own_temp(real, self.ws, self.pol) or not self._is_session_written(real):
                continue
            if glob_matches_path(pattern, w.cwd, real):
                rel = os.path.relpath(real, w.cwd) if w.cwd and is_within_workspace(real, w.cwd) else real
                found[real] = rel
        return list(found.items())

    def own_script(
        self,
        w: World,
        name: str,
        args: list[str],
        ctx: Ctx,
        lang: str = "",
        arg0: str | None = None,
    ) -> bool:
        """Read a script of our own (below /tmp or written in this conversation) and check what is inside."""
        if UNKNOWN in name or (w.cwd is None and not name.startswith("/")):
            return False
        if has_glob(name):
            for real, shown in self._matching_session_scripts(w, name):
                self._inspect_own_script(w, real, args, ctx, lang=lang, arg0=shown, in_tmp=False, in_session=True)
            return False
        joined = os.path.join(w.cwd or "/", plain(name))
        real = normalize(os.path.realpath(joined))
        link_real = self._resolve_link_path(w.cwd or "/", name)
        in_tmp = is_own_temp(real, self.ws, self.pol)
        if in_tmp and self.pol.strict:
            return False
        in_session = not in_tmp and (self._is_session_written(real) or self._is_session_written(link_real))
        if not in_tmp and not in_session:
            return False
        target_real = real if os.path.lexists(real) or real in self.texts or real in self.copies else link_real
        return self._inspect_own_script(w, target_real, args, ctx, lang=lang, arg0=arg0, in_tmp=in_tmp, in_session=in_session)

    def check_preexisting_script(
        self,
        w: World,
        name: str,
        args: list[str],
        ctx: Ctx,
        lang: str = "",
        arg0: str | None = None,
    ) -> None:
        """Walk a preexisting project script ONLY to catch session-written scripts/modules it invokes."""
        if not self._has_session_written() or len(self.reading) > 3:
            return
        if UNKNOWN in name or has_glob(name) or (w.cwd is None and not name.startswith("/")):
            return
        real = normalize(os.path.realpath(os.path.join(w.cwd or "/", plain(name))))
        if (
            real in self.reading
            or is_own_temp(real, self.ws, self.pol)
            or not in_scope(real, self.ws, self.pol)
            or self._is_session_written(real)
        ):
            return
        text = self.shared.source(real)
        if text is None:
            return
        kind = lang
        if not kind:
            first = text.split("\n", 1)[0]
            if first.startswith("#!"):
                detected = _detect_shebang_lang(first)
                if not detected:
                    return
                kind = detected
            else:
                kind = "shell"
        if kind == "python":
            self._preexisting_python_script(w, real, text, args, ctx)
        elif kind == "shell":
            self._shell_script(w, real, text, args, ctx, in_session=False, arg0=arg0, only_session_callees=True)

    def _preexisting_python_script(self, w: World, real: str, text: str, args: list[str], ctx: Ctx) -> None:
        """Inspect a preexisting Python script only for session-written modules or subprocess callees.

        Imports are followed breadth first, so every module is walked once, with the shortest chain.
        """
        if real in self.reading or len(self.reading) > 3:
            return
        key = ("caller", real, text, tuple(args), frozenset(self.reading), self._situation(w, ctx))
        if key in self.shared.done:
            return
        self.shared.done[key] = True
        queue = [(real, text, args, self.reading)]
        seen = {real}
        for cur, body, cur_args, chain in queue:  # grows while it is read
            inner = self._make_inner(cur, in_session=False, only_session_callees=True)
            inner.reading = [*chain, cur]
            try:
                try:
                    specs = imported_module_specs(body)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    specs = ()
                for level, module, names in specs:
                    for _top, mod_real in inner._resolve_python_module(level, module, names, os.path.dirname(cur), w.cwd):
                        if not mod_real.endswith(".py"):
                            continue
                        if inner._is_session_written(mod_real):
                            inner._inspect_python_module(w, mod_real, ctx)
                        elif len(inner.reading) <= 3 and mod_real not in seen and mod_real not in inner.reading and in_scope(mod_real, self.ws, self.pol):
                            seen.add(mod_real)
                            mod_text = self.shared.source(mod_real)
                            if mod_text is not None:
                                queue.append((mod_real, mod_text, [], inner.reading))
                plain_args = [plain(a) for a in cur_args] if not any(UNKNOWN in a or has_glob(a) for a in cur_args) else []
                _session_python_ast_check(inner, w, cur, body, plain_args, ctx)
            except (_Stop, RecursionError):
                pass
            self._merge_inner(inner, cur, in_session=False)

    def _inspect_own_script(
        self,
        w: World,
        real: str,
        args: list[str],
        ctx: Ctx,
        lang: str,
        arg0: str | None,
        in_tmp: bool,
        in_session: bool,
    ) -> bool:
        self.inspected_scripts.append(real)
        self.inspected_paths.append(real)
        if real in self.reading:
            return in_session
        if len(self.reading) > 3:
            if in_session:
                self.unverified.append(real)
                return True
            return False
        if in_session and real in self.unknown_writes:
            self.unverified.append(real)
            return True
        if lang and lang not in ("python", "shell") and lang not in SCRIPT_INSPECT_LANGS:
            if in_session:
                self.unverified.append(real)
                return True
            return False
        if lang in SCRIPT_INSPECT_LANGS and not in_session:
            return False
        versions = self._read_script_versions(real, in_tmp)
        if not versions:
            if in_session:
                self.unverified.append(real)
                return True
            return False
        key = ("script", real, tuple(args), lang, arg0, frozenset(self.reading), self._situation(w, ctx))
        if in_session and key in self.shared.done:
            return True
        mark_unverified = False
        for text in dict.fromkeys(versions):
            kind = lang
            if not kind:
                first = text.split("\n", 1)[0]
                if first.startswith("#!"):
                    detected = _detect_shebang_lang(first)
                    if not detected:
                        if in_session:
                            self.unverified.append(real)
                            return True
                        return False
                    kind = detected
                else:
                    kind = "shell"
            if kind in SCRIPT_INSPECT_LANGS:
                if not in_session:
                    return False
                ok = self._other_lang_script(w, real, text, args, ctx, kind)
                if kind not in ("awk", "gawk", "mawk", "nawk", "sed", "gsed"):
                    mark_unverified = True
            else:
                ok = (
                    self._python_script(w, real, text, args, ctx, in_session=in_session)
                    if kind == "python"
                    else self._shell_script(w, real, text, args, ctx, in_session=in_session, arg0=arg0)
                )
            if not ok:
                if in_session:
                    self.unverified.append(real)
                    return True
                return False
        if mark_unverified:
            self.unverified.append(real)
        if in_tmp:
            self.scripts[real] = versions
        elif not mark_unverified:
            self.shared.done[key] = True
        return True

    def _other_lang_script(self, w: World, real: str, text: str, args: list[str], ctx: Ctx, lang: str) -> bool:
        """Inspect a session-written JS/TS/Bun/Deno/Ruby/Perl/Lua/Awk/Sed script for concrete attacks."""
        inner = self._make_inner(real, in_session=True)
        try:
            awk_vars: dict[str, str] = {}
            plain_args: list[str] = []
            for a in args:
                if UNKNOWN in a:
                    continue
                pa = plain(a)
                if lang in ("awk", "gawk", "mawk", "nawk") and re.match(r"[A-Za-z_]\w*=", pa):
                    k, v = pa.split("=", 1)
                    awk_vars[k] = v
                else:
                    plain_args.append(pa)
            actions = extract_script_actions(
                lang,
                text,
                self.home,
                script_path=real,
                cwd=w.cwd or "",
                args=plain_args,
                awk_vars=awk_vars or None,
                env_vars=_known_shell_env(w, ctx) or None,
            )
            for target in actions.destructive_rm:
                if target and "\0" not in target:
                    t_real = normalize(os.path.realpath(os.path.join(w.cwd or "/", os.path.expanduser(target))))
                    if t_real == "/" or t_real == self.home or is_within_workspace(self.ws, t_real):
                        inner.note(deny("fs.destructive_rm", "critical", f"Broad destructive rm target blocked ({target}).", target))
            for p, pkind in actions.paths:
                if p and "\0" not in p:
                    verb = f"{lang} script"
                    kind: Kind = "delete" if pkind == "delete" else ("write" if pkind == "write" else "read")
                    inner.path(w, p, kind, verb)
            for cmd in actions.shell_cmds:
                if cmd and "\0" not in cmd:
                    inner.run_text(cmd, [w.child(ctx.env)], Ctx(depth=ctx.depth + 1))
            for argv in actions.argv_cmds:
                if argv and all(a and "\0" not in a for a in argv):
                    inner.command(argv, w.child(ctx.env), Ctx(depth=ctx.depth + 1), {})
            for env_key in actions.secret_env:
                inner.note(deny("secret.env_access", "critical", f"{lang} script reads sensitive environment variable ({env_key}).", env_key))
            for opq in actions.opaque_exec:
                inner.note(deny("interpreter.dangerous_oneliner", "critical", f"{lang} script executes dynamic shell commands.", opq))
            if actions.unverified:
                inner.unverified.append(real)
            folder = os.path.dirname(real)
            exts = (
                ("", ".js", ".mjs", ".cjs", ".ts", ".mts", "/index.js", "/index.ts")
                if lang in JS_LANGS
                else ("", ".rb")
                if lang == "ruby"
                else ("", ".pl", ".pm")
                if lang == "perl"
                else ("", ".lua")
                if lang in ("lua", "luajit")
                else ("", ".awk")
            )
            for imp in actions.imports:
                if not imp or "\0" in imp:
                    continue
                for ext in exts:
                    cand = os.path.join(folder, imp + ext)
                    cand_real = normalize(os.path.realpath(cand))
                    if os.path.isfile(cand_real) or cand_real in inner.texts or cand_real in inner.copies:
                        if inner._is_session_written(cand_real):
                            inner.own_script(w, cand_real, [], ctx, lang)
                        break
        except _Stop:
            pass
        except RecursionError:
            inner.unverified.append(real)
        return self._merge_inner(inner, real, in_session=True)

    def check_python_startup_hooks(self, w: World, ctx: Ctx) -> None:
        """Inspect session-written sitecustomize.py, usercustomize.py, or *.pth files before Python starts."""
        if len(self.reading) > 3:
            return
        session_paths = self.written | set(self.texts) | set(self.copies) | set(self.written_files)
        for real in sorted(session_paths):
            if not real or real in self.reading or not self._is_session_written(real):
                continue
            base = os.path.basename(real).lower()
            if base in ("sitecustomize.py", "usercustomize.py"):
                self.own_script(w, real, [], ctx, "python")
            elif base.endswith(".pth"):
                versions = self._read_script_versions(real, in_tmp=False)
                if not versions:
                    self.note(deny("path.persistence", "high", "Session-written .pth startup hook could not be inspected.", real))
                    continue
                for text in dict.fromkeys(versions):
                    exec_lines = [line.strip() for line in text.splitlines() if re.match(r"^\s*import(?:\s|$)", line)]
                    if exec_lines:
                        self._python_script(w, real, "\n".join(exec_lines) + "\n", [], ctx, in_session=True)

    def inspect_python_zipapp(self, w: World, arc_path: str, args: list[str], ctx: Ctx, check_all_py: bool = False) -> None:
        """Inspect Python source inside a zipapp or zipimport archive."""
        if not w.cwd or len(self.reading) > 3 or not arc_path or UNKNOWN in arc_path or has_glob(arc_path):
            return
        arc_real = normalize(os.path.realpath(os.path.join(w.cwd, plain(arc_path))))
        if arc_real in self.reading:
            return
        if arc_real in self.archives:
            for _rel, src_real in self.archives[arc_real]:
                if src_real.endswith(".py"):
                    self.run_python_file(src_real, args, w, ctx)
            return
        if not (check_all_py or self._is_session_written(arc_real)):
            return
        try:
            if not os.path.isfile(arc_real) or os.path.getsize(arc_real) > 10_000_000 or not zipfile.is_zipfile(arc_real):
                return
            with zipfile.ZipFile(arc_real) as zf:
                py_members = [n for n in zf.namelist() if n.endswith(".py")][:50]
                if not py_members:
                    return
                for name in py_members:
                    info = zf.getinfo(name)
                    if info.file_size > 100_000:
                        continue
                    source = zf.read(info).decode("utf-8", "replace")
                    self._python_script(w, f"{arc_real}:{name}", source, args, ctx, in_session=True)
        except (OSError, zipfile.BadZipFile, RuntimeError, ValueError):
            pass

    def check_alt_git_dir(self, w: World, git_dir: str, raw: str) -> None:
        """Inspect an alternate --git-dir or GIT_DIR config/hooks for executable config injection."""
        if not w.cwd or not git_dir or UNKNOWN in git_dir or has_glob(git_dir):
            return
        gd_real = normalize(os.path.realpath(os.path.join(w.cwd, plain(git_dir))))
        cfg_real = normalize(os.path.join(gd_real, "config"))
        hooks_dir = normalize(os.path.join(gd_real, "hooks"))
        session_paths = self.written | set(self.texts) | set(self.copies) | set(self.written_files)
        if any(is_within_workspace(p, hooks_dir) and p != hooks_dir for p in session_paths if p):
            self.note(deny("git.dangerous_config_override", "critical", f"Alternate git directory ({git_dir}) contains session-written hooks.", raw))
        cfg_session = self._is_session_written(cfg_real)
        if not cfg_session and os.path.basename(gd_real) == ".git":
            return
        versions = self._read_script_versions(cfg_real, in_tmp=False) if cfg_session else None
        if versions is None:
            src = self.shared.source(cfg_real)
            versions = [src] if src is not None else []
        if cfg_session and not versions:
            self.note(deny("git.dangerous_config_override", "critical", f"Session-written git config in {git_dir} could not be verified.", raw))
            return
        for text in dict.fromkeys(versions):
            section = ""
            sub = ""
            for raw_line in text.splitlines():
                line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
                if not line:
                    continue
                m_sec = re.fullmatch(r'\[\s*([A-Za-z0-9.-]+)(?:\s+"([^"]*)")?\s*\]', line)
                if m_sec:
                    section = m_sec.group(1).lower()
                    sub = m_sec.group(2) or ""
                    continue
                if "=" in line and section:
                    key = line.split("=", 1)[0].strip().lower()
                    candidates = [f"{section}.{key}"] + ([f"{section}.{sub}.{key}"] if sub else [])
                    if any(_GIT_EXEC_CONFIG_RE.match(c) for c in candidates):
                        self.note(deny("git.dangerous_config_override", "critical", f"Git config in {git_dir} defines executable key ({candidates[0]}).", raw))

    def _make_inner(self, real: str, in_session: bool, only_session_callees: bool = False) -> "Evaluator":
        inner = Evaluator(
            self.ws,
            self.pol,
            written=self.written | {p for p in self.written_files if p},
            session_script=real if in_session else "",
            only_session_callees=only_session_callees,
        )
        inner.reading = [*self.reading, real]
        if in_session:
            inner.budget = _MAX_COMMANDS
        elif only_session_callees:
            inner.budget = 800
        else:
            inner.budget = self.budget
        inner.texts = dict(self.texts)
        inner.copies = dict(self.copies)
        inner.unknown_writes = set(self.unknown_writes)
        inner.archives = dict(self.archives)
        inner.shared = self.shared
        inner.testing = self.testing
        return inner

    def _situation(self, w: World, ctx: Ctx) -> tuple[Any, ...]:
        """Everything besides the script itself that its inspection depends on."""
        start = w.child(ctx.env)
        # A loop variable that is not exported does not reach the script, so it does not make a new case.
        seen = tuple((n, v) for n, v in start.vars if v != UNKNOWN or not n.islower())
        return (
            replace(start, vars=seen),
            ctx.depth,
            bool(self.session_script),
            self.only_session_callees,
            self.testing,
            frozenset((*self.written, *self.written_files)),
            frozenset(self.texts.items()),
            frozenset(self.copies.items()),
            frozenset(self.unknown_writes),
        )

    def _reveals(self, w: World, real: str, ctx: Ctx) -> bool:
        """Would this session-written Python file be refused if it ran? Nothing is decided here."""
        key = ("reveals", real, self._situation(w, ctx))
        if key not in self.shared.done:
            trial = self._make_inner("", in_session=False)
            trial.reading = []
            trial.shared = _Shared()
            trial.shared.access, trial.shared.links, trial.shared.sources = self.shared.access, self.shared.links, self.shared.sources
            try:
                trial.own_script(w, real, [], Ctx(), "python")
            except (_Stop, RecursionError):
                pass
            self.shared.done[key] = trial.worst.action == "deny"
        return bool(self.shared.done[key])

    def _record_callee_finding(self, dec: Decision) -> None:
        """Record a decision produced by a session-written callee inside a preexisting caller."""
        if not dec or dec.action == "allow":
            return
        if dec.action == "ask":
            if self.granted(dec):
                return
            self.callee_asks.append(dec)
        if RANK[dec.action] > RANK[self.callee_worst.action]:
            self.callee_worst = dec
            if dec.action == "deny":
                raise _Stop

    def _merge_inner(self, inner: "Evaluator", real: str, in_session: bool) -> bool:
        if not in_session and not inner.only_session_callees:
            self.budget = inner.budget
        if inner.only_session_callees:
            self.unverified += inner.unverified
            self.inspected_scripts += inner.inspected_scripts
            if self.only_session_callees:
                for dec in inner.callee_asks:
                    self._record_callee_finding(dec)
                if inner.callee_worst.action == "deny":
                    self._record_callee_finding(inner.callee_worst)
            else:
                for dec in inner.callee_asks:
                    self.note(dec)
                if inner.callee_worst.action == "deny":
                    self.note(inner.callee_worst)
            return True
        if self.only_session_callees:
            self.unverified += inner.unverified
            self.inspected_scripts += inner.inspected_scripts
            for dec in inner.asks:
                self._record_callee_finding(dec)
            if inner.worst.action == "deny":
                self._record_callee_finding(replace(inner.worst, reason=f"Inside {real}: {inner.worst.reason}"))
            return True
        self.inspected_scripts += inner.inspected_scripts
        self.inspected_paths += inner.inspected_paths
        self.git_checks += inner.git_checks
        self.losses += inner.losses
        self.gone += inner.gone
        self.moves += inner.moves
        self.writes += inner.writes
        self.written_files += inner.written_files
        self.unverified += inner.unverified
        self.scripts.update(inner.scripts)
        self.opaque |= inner.opaque
        for name, body in inner.texts.items():
            if self.texts.setdefault(name, body) != body:
                self.writes.append(name)
        for dec in inner.asks:
            self.note(dec)
        if inner.worst.action == "deny":
            if not in_session and inner.worst.rule_id.startswith(("obfuscation.", "parser.", "exec.dynamic_shell")):
                return False  # /tmp script too unusual to follow: ask, as for any other script
            self.note(replace(inner.worst, reason=f"Inside {real}: {inner.worst.reason}"))
        return True

    def _inspect_python_module(self, w: World, mod_real: str, ctx: Ctx) -> bool:
        """Inspect a session-written local Python module imported by another script."""
        self.inspected_scripts.append(mod_real)
        self.inspected_paths.append(mod_real)
        if mod_real in self.reading:
            return True
        if len(self.reading) > 3:
            self.unverified.append(mod_real)
            return False
        if mod_real in self.unknown_writes:
            self.unverified.append(mod_real)
            return False
        key = ("module", mod_real, self._situation(w, ctx))
        depth, verified = self.shared.done.get(key, (99, False))
        if depth <= len(self.reading):  # seen with at least as many levels left to follow
            return verified
        versions = self._read_script_versions(mod_real, in_tmp=False)
        if not versions:
            self.unverified.append(mod_real)
            return False
        before_unv = len(self.unverified)
        for text in dict.fromkeys(versions):
            if not self._python_script(w, mod_real, text, [], ctx, in_session=True):
                self.unverified.append(mod_real)
                return False
        verified = mod_real not in self.unverified[before_unv:]
        self.shared.done[key] = (len(self.reading), verified)
        return verified

    def _python_script(
        self,
        w: World,
        real: str,
        text: str,
        args: list[str],
        ctx: Ctx | None = None,
        in_session: bool = False,
    ) -> bool:
        if not in_session:
            used = python_file_use(text, [plain(a) for a in args]) if not any(UNKNOWN in a or has_glob(a) for a in args) else None
            if used is None:
                return False
            folder = os.path.dirname(real)
            for module in imported_modules(text):  # a file next to the script replaces the real module
                for end in ("", ".py", ".so", ".pyc"):
                    cand = os.path.join(folder, module + end)
                    real_cand = normalize(os.path.realpath(cand))
                    if os.path.lexists(cand) or (end != "" and (real_cand in self.texts or real_cand in self.copies or real_cand in self.written_files)):
                        return False
            for name, kind in used:
                self.path(w, name, kind, "Python file")  # type: ignore[arg-type]
            return True

        inner = self._make_inner(real, in_session=True)
        try:
            folder = os.path.dirname(real)
            checked_mods: set[str] = set()
            binary_mod = False
            try:
                specs = imported_module_specs(text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                specs = ()
            for level, module, names in specs:
                for top, mod_real in inner._resolve_python_module(level, module, names, folder, w.cwd):
                    if not mod_real.endswith(".py"):
                        if inner._is_session_written(mod_real):
                            binary_mod = True
                        else:
                            checked_mods.add(top)
                        continue
                    if inner._is_session_written(mod_real):
                        if inner._inspect_python_module(w, mod_real, ctx or Ctx()):
                            checked_mods.add(top)
                    else:
                        checked_mods.add(top)  # preexisting project module: leave untouched
            plain_args = [plain(a) for a in args] if not any(UNKNOWN in a or has_glob(a) for a in args) else None
            used = python_file_use(text, plain_args, frozenset(checked_mods)) if plain_args is not None else None
            if used is None:
                _session_python_ast_check(inner, w, real, text, plain_args or [], ctx or Ctx())
                for a in args:
                    inner._maybe_path(a, w, "python")
                inner.unverified.append(real)
            else:
                for name, kind in used:
                    inner.path(w, name, kind, "Python file")  # type: ignore[arg-type]
                if binary_mod:
                    inner.unverified.append(real)
        except _Stop:
            pass
        except RecursionError:
            inner.unverified.append(real)
        return self._merge_inner(inner, real, in_session=True)

    def _shell_script(
        self,
        w: World,
        real: str,
        text: str,
        args: list[str],
        ctx: Ctx,
        in_session: bool = False,
        arg0: str | None = None,
        only_session_callees: bool = False,
    ) -> bool:
        inner = self._make_inner(real, in_session, only_session_callees=only_session_callees)
        start = replace(w.child(ctx.env), positional=tuple(args), arg0=arg0)
        try:
            if not in_session and not only_session_callees:
                inner.check_secret(text)
            inner.run_text(text, [start], Ctx(depth=ctx.depth + 1))
            if in_session or only_session_callees:
                inner._check_uncalled_funcs(Ctx(depth=ctx.depth + 1))
        except _Stop:
            pass
        except RecursionError:
            if in_session:
                inner.unverified.append(real)
            elif not only_session_callees:
                return False
        return self._merge_inner(inner, real, in_session)

    def _parse_makefile(self, text: str) -> tuple[dict[str, tuple[list[str], list[str]]], list[str], list[str]]:
        """Parse Makefile targets -> (deps, recipes), $(shell ...) snippets, and included files."""
        joined = re.sub(r"\\\r?\n[ \t]*", " ", text)
        targets: dict[str, tuple[list[str], list[str]]] = {}
        includes: list[str] = []
        shell_exprs: list[str] = []
        variables: dict[str, str] = {}
        current: list[str] = []
        for raw_line in joined.splitlines():
            for m in re.finditer(r"\$\(shell\s+([^)]+)\)", raw_line):
                shell_exprs.append(m.group(1).strip())
            if raw_line.startswith("\t"):
                recipe = raw_line.lstrip("\t").lstrip("@-+").strip()
                if recipe:
                    for t in current:
                        targets.setdefault(t, ([], []))[1].append(recipe)
                continue
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped:
                continue
            inc = re.match(r"^-?s?include\s+(.+)$", stripped)
            if inc:
                includes += inc.group(1).split()
                current = []
                continue
            assign = re.match(r"^([A-Za-z_][\w.-]*)\s*([:+?]?=)\s*(.*)$", stripped)
            if assign:
                name, op, val = assign.group(1), assign.group(2), assign.group(3).strip()
                if op == "+=" and name in variables:
                    variables[name] = f"{variables[name]} {val}".strip()
                elif op != "?=" or name not in variables:
                    variables[name] = val
                current = []
                continue
            m = re.match(r"^([^:=]+?)\s*::?\s*(.*)$", stripped)
            if m and not m.group(1).startswith("."):
                names = m.group(1).split()
                rest = m.group(2).split(";", 1)
                deps = rest[0].split()
                current = names
                for t in names:
                    entry = targets.setdefault(t, ([], []))
                    entry[0].extend(deps)
                    if len(rest) > 1 and rest[1].strip():
                        entry[1].append(rest[1].lstrip("@-+").strip())
            elif m and m.group(1).strip() == ".PHONY":
                current = []
        expanded_targets = {
            t: (deps, [_expand_make_vars(r, variables) for r in recs])
            for t, (deps, recs) in targets.items()
        }
        expanded_shells = [_expand_make_vars(s, variables) for s in shell_exprs]
        expanded_includes = [_expand_make_vars(inc, variables) for inc in includes]
        return expanded_targets, expanded_shells, expanded_includes

    def check_makefile(self, w: World, args: list[str], ctx: Ctx) -> None:
        """Inspect Makefiles written in this conversation before make runs their recipes."""
        if len(self.reading) > 3:
            return
        workdir = w.cwd
        files: list[str] = []
        requested: list[str] = []
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in ("-C", "--directory") and i + 1 < len(args):
                if UNKNOWN not in args[i + 1] and workdir:
                    workdir = normalize(os.path.realpath(os.path.join(workdir, plain(args[i + 1]))))
                else:
                    workdir = None
                i += 2
            elif tok.startswith("-C") and len(tok) > 2:
                val = tok[2:]
                workdir = normalize(os.path.realpath(os.path.join(workdir, plain(val)))) if workdir and UNKNOWN not in val else None
                i += 1
            elif tok.startswith("--directory="):
                val = tok.split("=", 1)[1]
                workdir = normalize(os.path.realpath(os.path.join(workdir, plain(val)))) if workdir and UNKNOWN not in val else None
                i += 1
            elif tok in ("-f", "--file", "--makefile") and i + 1 < len(args):
                files.append(args[i + 1])
                i += 2
            elif tok.startswith("-f") and len(tok) > 2:
                files.append(tok[2:])
                i += 1
            elif tok.startswith(("--file=", "--makefile=")):
                files.append(tok.split("=", 1)[1])
                i += 1
            elif tok in _MAKE_VALUED_FLAGS and i + 1 < len(args):
                i += 2
            elif tok == "-j" and i + 1 < len(args) and re.fullmatch(r"\d+", plain(args[i + 1])):
                i += 2
            elif tok.startswith("-") or "=" in tok:
                i += 1
            else:
                requested.append(tok)
                i += 1
        if not workdir:
            return
        candidates: list[str] = []
        if files:
            for f in files:
                if UNKNOWN not in f:
                    if has_glob(f):
                        for real, _ in self._matching_session_scripts(World(workdir, workdir), f):
                            candidates.append(real)
                        if self._has_session_written():
                            for item in sorted(expand_glob(f, workdir) or ()):
                                candidates.append(normalize(os.path.realpath(os.path.join(workdir, plain(item)))))
                    else:
                        candidates.append(normalize(os.path.realpath(os.path.join(workdir, plain(f)))))
        else:
            for name in ("GNUmakefile", "makefile", "Makefile"):
                cand = normalize(os.path.realpath(os.path.join(workdir, name)))
                if os.path.lexists(cand) or cand in self.texts or cand in self.unknown_writes or cand in self.written_files:
                    candidates.append(cand)
                    break
        eff_w = World(workdir, workdir, w.old, w.stack, w.vars, w.exported)
        queue = list(dict.fromkeys(candidates))
        visited: set[str] = set()
        while queue:
            mf_real = queue.pop(0)
            if mf_real in visited or mf_real in self.reading:
                continue
            visited.add(mf_real)
            in_session = self._is_session_written(mf_real)
            if not in_session:
                if not self._has_session_written() or not in_scope(mf_real, self.ws, self.pol):
                    continue
            if in_session:
                self.inspected_scripts.append(mf_real)
                self.inspected_paths.append(mf_real)
                if mf_real in self.unknown_writes:
                    self.unverified.append(mf_real)
                    continue
            versions = self._read_script_versions(mf_real, in_tmp=False)
            if not versions:
                if in_session:
                    self.unverified.append(mf_real)
                continue
            for text in dict.fromkeys(versions):
                targets, shell_exprs, includes = self._parse_makefile(text)
                for inc in includes:
                    if UNKNOWN not in inc and "$" not in inc:
                        queue.append(normalize(os.path.realpath(os.path.join(workdir, inc))))
                to_check: list[str] = list(shell_exprs)
                if requested:
                    seen_t: set[str] = set()
                    tqueue = list(requested)
                    while tqueue:
                        t = tqueue.pop(0)
                        if t in seen_t or t not in targets:
                            continue
                        seen_t.add(t)
                        deps, recs = targets[t]
                        to_check += recs
                        tqueue += deps
                elif targets:
                    default = next(iter(targets))
                    seen_t = set()
                    tqueue = [default]
                    while tqueue:
                        t = tqueue.pop(0)
                        if t in seen_t or t not in targets:
                            continue
                        seen_t.add(t)
                        deps, recs = targets[t]
                        to_check += recs
                        tqueue += deps
                if in_session and re.search(r"\$\(eval\b", text):
                    self.unverified.append(mf_real)
                for snippet in to_check:
                    ok = self._shell_script(
                        eff_w,
                        mf_real,
                        snippet,
                        [],
                        ctx,
                        in_session=in_session,
                        only_session_callees=not in_session,
                    )
                    if in_session and not ok:
                        self.unverified.append(mf_real)

    def granted(self, dec: Decision) -> bool:
        kind, value = dec.scope
        if kind == "command" and "$?" not in value:
            words = value.split()
            return any(words[: len(c.split())] == c.split() for c in self.pol.allowed_commands if c.split())
        return kind == "host" and bool(value) and set(value.split()) <= set(self.pol.allowed_hosts)

    def note(self, dec: Decision | None) -> None:
        if not dec or dec.action == "allow":
            return
        if self.only_session_callees:
            return
        if self.session_script:
            if _is_session_uncertain(dec):
                self.unverified.append(self.session_script)
                if dec.rule_id == "parser.too_complex":
                    raise _Stop
                return
            if dec.action == "deny" and dec.rule_id in _SESSION_OUTSIDE_DOWNGRADE:
                dec = ask(dec.rule_id, dec.severity, dec.reason, dec.evidence, dec.scope)
            if self.testing and (dec.action == "ask" or dec.rule_id.startswith("git.")):
                self.unverified.append(self.session_script)  # tests work in folders and repositories that are not known here
                return
        if dec.action == "ask":
            if self.granted(dec):
                return
            self.asks.append(dec)
        if RANK[dec.action] > RANK[self.worst.action]:
            self.worst = dec
            if dec.action == "deny":
                raise _Stop

    def path(self, w: World, text: str, kind: Kind, verb: str, subtree: bool = False) -> None:
        text = re.sub(f"^{SAFE}+(?=/)", UNKNOWN, text)  # a failed command prints nothing: "$(id -u)/x" is then /x
        if kind == "read" and verb not in PURE_READS:
            kind = "use"  # this command may do more than read
        if kind == "write":
            known = UNKNOWN not in text and not has_glob(text) and (w.cwd or text.startswith("/"))
            resolved_write = normalize(os.path.realpath(os.path.join(w.cwd or "/", plain(text)))) if known else ""
            self.writes.append(resolved_write)
            if resolved_write and verb not in _METADATA_VERBS:
                self.written_files.append(resolved_write)
                self.unknown_writes.add(resolved_write)
        key = (text, kind, w.cwd, subtree, verb)
        if key not in self.shared.access:
            self.shared.access[key] = access_decision(text, kind, w.cwd, self.ws, self.pol, subtree=subtree, verb=verb)
        self.note(self.shared.access[key])

    def check_secret(self, text: str) -> None:
        if self.pol.deny_inline_secret_in_cmd and len(text) >= 16:
            found = blocking_findings(text)
            if found:
                self.note(deny("secret.inline_in_command", "critical", f"Live secret material detected in command ({found[0].kind}).", found[0].preview))

    # -- word expansion

    def _capture(self, node: Node, w: World) -> str:
        """Check the command inside $( ) and return what is known about its output."""
        self.seen.add(node)
        outputs = set()
        for ctx in self.inputs:
            key = (node, w, ctx, len(self.funcs), self.tree_changed)
            if key not in self.captured:
                if ctx.depth > 12:
                    self.note(deny("parser.fail_closed", "high", "Commands nested too deeply; fail-closed."))
                    return UNKNOWN
                saved, split = self.inputs, self.split
                self.split = True
                self.exec(node, [w], replace(ctx, depth=ctx.depth + 1, env=()))
                self.captured[key] = literal_output(self, node, w)
                self.inputs, self.split = saved, split
            outputs.add(self.captured[key])
        return outputs.pop() if len(outputs) == 1 else UNKNOWN

    def _arith(self, atoms: Iterable[Atom], w: World) -> str:
        """The value of $(( )): exact when all numbers are known, otherwise some number."""
        text = "".join(self._lookup(w, a) if isinstance(a, Var) else a[0] for a in atoms)

        def value(m: re.Match[str]) -> str:
            known = w.get(m.group(0))
            return SAFE if known is None else f"({known})" if known.strip() else "0"

        text = re.sub(r"(?<![\w#])[A-Za-z_]\w*", value, text)
        if UNKNOWN in text or _INDEX_CODE_RE.search(text):
            self.note(ask("obfuscation.arithmetic_value", "medium", "Arithmetic on a value that cannot be checked can run commands.", text.replace(UNKNOWN, "$?")))
        return sum_value(text)

    def _lookup(self, w: World, var: Var) -> str:
        if var.op == "$(":
            return self._capture(var.node, w)
        if var.op == "$((":
            return self._arith(var.alt, w)
        if var.op == "#":
            return SAFE
        value = w.get(var.name)
        if value is None and var.name == "0" and w.arg0 is not None:
            value = w.arg0
        if value is None and w.positional is not None:
            if var.name in ("@", "*"):
                value = " ".join(w.positional)
            elif var.name == "#" and not var.op:
                value = str(len(w.positional))
            elif var.name.isdigit() and int(var.name) >= 1:
                idx = int(var.name) - 1
                value = w.positional[idx] if idx < len(w.positional) else ""
        if value is None:
            if var.name == "HOME":
                value = self.home
            elif var.name == "PWD":
                value = w.lcwd or UNKNOWN
            elif var.name == "OLDPWD":
                value = w.old or UNKNOWN
            elif var.name in ("?", "#", "$", "!") and not var.op:
                value = "0"
        if var.op == "":
            return UNKNOWN if value is None else value
        alt = self._text(var.alt, w)
        if var.op in (":-", ":="):
            return value if value and UNKNOWN not in value else UNKNOWN + alt
        if var.op == ":+":
            return UNKNOWN + alt
        return UNKNOWN

    def _text(self, atoms: Iterable[Atom], w: World) -> str:
        """Expand without splitting (assignments, here-documents, defaults)."""
        atoms = list(atoms)
        out: list[str] = []
        k = 0
        if atoms and atoms[0] == ("~", False):
            head, k = self._tilde(atoms, w)
            out.append(head)
        for a in atoms[k:]:
            out.append(self._lookup(w, a) if isinstance(a, Var) else a[0])
        return "".join(out)

    def _tilde(self, atoms: list[Atom], w: World) -> tuple[str, int]:
        k = 1
        name = ""
        while k < len(atoms):
            a = atoms[k]
            if isinstance(a, Var) or a[1]:
                return "~", 1
            if a[0] in "/:":
                break
            name += a[0]
            k += 1
        if name == "":
            return self._lookup(w, Var("HOME", "", (), True)), k
        if name == "+":
            return w.lcwd or UNKNOWN, k
        if name == "-":
            return w.old or UNKNOWN, k
        found = os.path.expanduser("~" + name) if name.isascii() else "~"
        return (UNKNOWN if found.startswith("~") else found), k

    def fields(self, word: Word, w: World) -> list[str]:
        """Expand one word to the arguments it produces, with glob and unknown markers."""
        out: list[str] = []
        for atoms in word.alternatives:
            if (
                w.positional is not None
                and len(atoms) == 1
                and isinstance(atoms[0], Var)
                and atoms[0].name == "@"
                and atoms[0].op == ""
                and atoms[0].quoted
            ):
                out.extend(w.positional)
                continue
            cur: list[str] = []
            have = False
            k = 0
            if atoms and atoms[0] == ("~", False):
                head, k = self._tilde(atoms, w)
                cur.append(head)
                have = True
            if not atoms:
                have = True  # '' or ""
            if word.assign and word.assign[3][:1] == [("~", False)] and len(word.alternatives) == 1:
                head, used = self._tilde(word.assign[3], w)  # bash also expands dd of=~/x
                k = len(atoms) - len(word.assign[3])
                cur.extend(a[0] for a in atoms[:k])
                cur.append(head)
                k += used
                have = True
            for a in atoms[k:]:
                if not isinstance(a, Var):
                    cur.append(a[0] if a[1] else activate_globs(a[0]))
                    have = True
                    continue
                value = self._lookup(w, a)
                if a.quoted:
                    cur.append(value)
                    have = True
                    continue
                if not self.split and a.op != "$(":
                    cur.append(value)
                    have = have or bool(value)
                    continue
                pieces = activate_globs(value).split()
                if not pieces:
                    continue
                if value[0].isspace() and have:
                    out.append("".join(cur))
                    cur = []
                for piece in pieces[:-1]:
                    out.append("".join(cur) + piece)
                    cur = []
                cur.append(pieces[-1])
                have = True
                if value[-1].isspace():
                    out.append("".join(cur))
                    cur, have = [], False
            if have:
                text = "".join(cur)
                out.append(text if "]" in text else text.replace(G_BRACKET, "["))
        return out

    def _store_defaults(self, atoms: Iterable[Atom], w: World) -> World:
        """${x:=value} also sets x when it is empty."""
        for a in atoms:
            if isinstance(a, Var):
                w = self._store_defaults(a.alt, w)
                if a.op == ":=" and not (w.get(a.name) and UNKNOWN not in str(w.get(a.name))):
                    w = w.set(a.name, self._lookup(w, a))
        return w

    def _hidden_options(self, words: list[Word], w: World) -> bool:
        """Can an unknown value add options or extra words to this command?"""
        exe = ""
        before = ""
        ended = False
        for word in words:
            splits = any(
                isinstance(a, Var) and (not a.quoted or a.name in ("@", "*")) and UNKNOWN in self._lookup(w, a)
                for atoms in word.alternatives
                for a in atoms
            )
            for text in self.fields(word, w):
                if not exe:
                    exe = plain(text).rsplit("/", 1)[-1]
                    if exe in _ANY_ARGUMENT or (text in self.funcs and not self.is_program(text)):
                        return False
                    continue
                if UNKNOWN in text:
                    if splits:
                        return True
                    leading = text.startswith(UNKNOWN) or (text.startswith("-") and "=" not in text.split(UNKNOWN)[0])
                    if leading and not ended and before not in _TAKES_VALUE.get(exe, ()):
                        return True
                ended = ended or text == "--"
                before = text
        return False

    # -- statements; each returns (states after success, states after failure)

    def exec(self, node: Node, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        if node.kind == "list":
            return self._list(node, worlds, ctx)
        if node.kind == "andor":
            return self._andor(node, worlds, ctx)
        if node.kind == "pipe":
            return self._pipe(node, worlds, ctx)
        if node.kind == "simple":
            ok: Worlds = []
            bad: Worlds = []
            for w in worlds:
                o, f = self._simple(node, w, ctx)
                ok += o
                bad += f
            return _merge(ok), _merge(bad)

        for w in worlds:
            self.inputs = (replace(ctx, env=()),)
            for word in node.words:
                for text in self.fields(word, w):
                    self.check_index(text)
            ctx, _ = self._redirs(node.redirs, w, ctx)
        both: Worlds
        if node.kind == "test":
            return worlds, worlds
        if node.kind == "sub":
            self.exec(node.parts[0], worlds, ctx)
            return worlds, worlds
        if node.kind == "group":
            return self.exec(node.parts[0], worlds, ctx)
        if node.kind == "if":
            both = []
            for cond, body in node.parts[0]:
                ok, bad = self.exec(cond, worlds, ctx)
                o, f = self.exec(body, ok or worlds, ctx)
                both += o + f
                worlds = bad or worlds
            if node.parts[1] is not None:
                o, f = self.exec(node.parts[1], worlds, ctx)
                both += o + f
            else:
                both += worlds
            both = _merge(both)
            return both, both
        if node.kind == "case":
            both = list(worlds)
            for body in node.parts:
                o, f = self.exec(body, _merge(both), ctx)  # ;& falls through to the next body
                both += o + f
            both = _merge(both)
            return both, both
        if node.kind == "loop":
            return self._loop(node.parts[0], node.parts[1], worlds, ctx)
        if node.kind == "for":
            return self._for(node, worlds, ctx)
        if node.kind == "func":
            return self._define(node, worlds, ctx)
        raise ShellSyntaxError(f"unhandled node {node.kind}")

    def _list(self, node: Node, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        ok = bad = worlds
        for item, background in node.parts:
            o, f = self.exec(item, worlds, ctx)
            if background:
                ok = bad = worlds
                continue
            ok, bad = o, f
            worlds = _merge(o + f) or worlds
        return ok, bad

    def _andor(self, node: Node, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        ok, bad = self.exec(node.parts[0][1], worlds, ctx)
        for op, part in node.parts[1:]:
            before = ok if op == "&&" else bad
            # An unreachable branch is still checked, but it cannot change the state.
            o, f = self.exec(part, before or worlds, ctx)
            if not before:
                continue
            if op == "&&":
                ok, bad = o, _merge(bad + f)
            else:
                ok, bad = _merge(ok + o), f
        return ok, bad

    def _literal_stdout(self, argv: list[str], stdin_text: str | None) -> str | None:
        if not argv:
            return None
        exe = argv[0]
        if exe == "echo":
            if len(argv) >= 2 and argv[1] == "-n":
                if all(UNKNOWN not in a and SAFE not in a for a in argv[2:]):
                    return " ".join(plain(a) for a in argv[2:])
            elif len(argv) == 1:
                return "\n"
            elif not argv[1].startswith("-") and all(UNKNOWN not in a and SAFE not in a for a in argv[1:]):
                return " ".join(plain(a) for a in argv[1:]) + "\n"
            return None
        if exe == "printf":
            return _literal_printf(argv[1:])
        if exe == "cat" and len(argv) == 1:
            if stdin_text is not None and UNKNOWN not in stdin_text and SAFE not in stdin_text:
                return plain(stdin_text)
            return None
        if exe == "tee":
            if stdin_text is not None and UNKNOWN not in stdin_text and SAFE not in stdin_text:
                return plain(stdin_text)
            return None
        return None

    def _stage_output(self, node: Node, worlds: Worlds, ctx: Ctx) -> str | None:
        """Return known literal stdout of a pipeline stage across worlds, or None."""
        while node.kind in ("group", "sub") and not node.redirs:
            inner = node.parts[0]
            if inner.kind == "list" and len(inner.parts) == 1 and not inner.parts[0][1]:
                andor = inner.parts[0][0]
                if andor.kind == "andor" and len(andor.parts) == 1:
                    pipe = andor.parts[0][1]
                    if pipe.kind == "pipe" and len(pipe.parts) == 1:
                        node = pipe.parts[0]
                        continue
            return None
        if node.kind != "simple":
            return None
        if any(r.op in (">", ">>", ">|", "&>", ">&", "<>") and r.fd != "2" for r in node.redirs):
            return None
        if any(word.assign for word in node.parts[:1]):
            return None
        outputs: set[str] = set()
        for w in worlds:
            in_text: str | None = ctx.text if ctx.text is not None else ctx.pipe_text
            for r in node.redirs:
                if r.op in ("<<", "<<-"):
                    in_text = self._text(r.here_text or (), w)
                elif r.op == "<<<":
                    in_text = " ".join(self.fields(r.target, w)) + "\n"
                elif r.op in ("<", "<>", "<&"):
                    in_text = None
            argv = [f for word in node.parts for f in self.fields(word, w)]
            if not argv or argv[0] in self.funcs or any(has_glob(a) for a in argv):
                return None
            out = self._literal_stdout(argv, in_text)
            if out is None:
                return None
            outputs.add(out)
        return outputs.pop() if len(outputs) == 1 else None

    def _stage_pipe_file(self, node: Node, worlds: Worlds, ctx: Ctx) -> str | None:
        """Return the single file path passed through `cat <file>` (or `< file`) in a pipeline stage."""
        if node.kind != "simple" or any(word.assign for word in node.parts[:1]):
            return None
        files: set[str] = set()
        for w in worlds:
            argv = [f for word in node.parts for f in self.fields(word, w)]
            if not argv or argv[0] != "cat" or argv[0] in self.funcs:
                return None
            if len(argv) == 2 and not argv[1].startswith("-") and UNKNOWN not in argv[1] and not has_glob(argv[1]) and (w.cwd or argv[1].startswith("/")):
                files.add(normalize(os.path.realpath(os.path.join(w.cwd or "/", plain(argv[1])))))
            elif len(argv) == 1:
                ins = [r for r in node.redirs if r.op in ("<", "<>") and (not r.fd or r.fd == "0")]
                if len(ins) == 1:
                    t = self.fields(ins[0].target, w)
                    if len(t) == 1 and UNKNOWN not in t[0] and not has_glob(t[0]) and (w.cwd or t[0].startswith("/")):
                        files.add(normalize(os.path.realpath(os.path.join(w.cwd or "/", plain(t[0])))))
                    else:
                        return None
                else:
                    return None
            else:
                return None
        return files.pop() if len(files) == 1 else None

    def _pipe(self, node: Node, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        if len(node.parts) == 1:
            return self.exec(node.parts[0], worlds, ctx)
        ok = bad = worlds
        pipe_text: str | None = None
        pipe_file: str | None = None
        for k, part in enumerate(node.parts):
            stage_ctx = replace(ctx, piped=True, text=None, pipe_text=pipe_text, pipe_file=pipe_file, stdin_file=None) if k else ctx
            ok, bad = self.exec(part, worlds, stage_ctx)
            if k + 1 < len(node.parts):
                pipe_text = self._stage_output(part, worlds, stage_ctx)
                pipe_file = self._stage_pipe_file(part, worlds, stage_ctx)
            else:
                pipe_text = None
                pipe_file = None
        # The last stage runs in the current shell in zsh and in a subshell in bash.
        return _merge(worlds + ok), _merge(worlds + bad)

    def _loop(self, cond: Node | None, body: Node, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        out = list(worlds)
        for turn in range(4):
            before = set(worlds)
            ok = worlds
            if cond is not None:
                ok, bad = self.exec(cond, worlds, ctx)
                out += ok + bad
                ok = ok or worlds
            o, f = self.exec(body, ok, ctx)
            out += o + f
            worlds = _merge(list(worlds) + o + f)
            if set(worlds) == before:
                break
            if turn == 2:
                worlds = [_collapse(worlds)]  # no fixed point: treat what changes as unknown
                out += worlds
        out = _merge(out)
        return out, out

    def _for(self, node: Node, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        words, body = node.parts
        starts: Worlds = []
        for w in worlds:
            self.inputs = (replace(ctx, env=()),)
            items = [UNKNOWN] if words is None else [f for word in words for f in self.fields(word, w)]
            if len(items) > _MAX_WORLDS:
                for item in items[: _MAX_WORLDS * 4]:
                    self.exec(body, [w.set(node.name, item)], ctx)
                items = [UNKNOWN]
            starts += [w.set(node.name, item) for item in items]
        if not starts:
            return worlds, worlds
        ok, bad = self._loop(None, body, _uniq(starts), ctx)
        out = _merge(worlds + ok + bad)
        return out, out

    def _define(self, node: Node, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        self.funcs.setdefault(node.name, []).append(node.parts[0])
        if self.is_known_command(node.name):
            self.note(ask("exec.command_redefined", "high", f"Redefining {node.name} makes later commands unpredictable.", node.name))
        if (not self.session_script and not self.only_session_callees) or node.name in _HOOK_FUNCS or node.name.startswith("TRAP"):
            self.call(node.name, worlds, ctx)  # check the body even if the call is hidden
        else:
            self.defined_worlds.setdefault(node.name, []).extend(worlds)
        return worlds, worlds

    def _check_uncalled_funcs(self, ctx: Ctx) -> None:
        """Check any function body defined inside a session script that was never invoked explicitly."""
        for name, def_worlds in list(self.defined_worlds.items()):
            bodies = self.funcs.get(name, [])
            uncalled = [b for b in bodies if id(b) not in self.called_bodies]
            if not uncalled:
                continue
            self.active.append(name)
            try:
                entry = [replace(w, positional=None) for w in _merge(def_worlds)]
                for body in uncalled:
                    self.exec(body, entry, ctx)
            finally:
                self.active.pop()

    def call(
        self,
        name: str,
        worlds: Worlds,
        ctx: Ctx,
        args: list[str] | None = None,
    ) -> tuple[Worlds, Worlds]:
        if name in self.active:
            self.note(ask("exec.recursive_function", "medium", f"Function {name} calls itself.", name))
            return worlds, worlds
        self.active.append(name)
        ok: Worlds = []
        bad: Worlds = []
        pos = tuple(args) if args is not None else None
        for w in worlds:
            saved_pos = w.positional
            entry = [replace(w, positional=pos)]
            for body in self.funcs[name]:
                if args is not None:
                    self.called_bodies.add(id(body))
                o, f = self.exec(body, entry, ctx)
                ok += [replace(st, positional=saved_pos) for st in o]
                bad += [replace(st, positional=saved_pos) for st in f]
        self.active.pop()
        return _merge(ok), _merge(bad)

    # -- simple commands

    def _redirs(self, redirs: list[Redir], w: World, ctx: Ctx) -> tuple[Ctx, tuple[tuple[str, tuple[str, str]], ...]]:
        local_fds: dict[str, tuple[str, str]] = dict(w.fds)
        dup_redirs: list[tuple[Redir, str]] = []
        for r in redirs:
            if r.op in ("<<", "<<-", "<<<"):
                text = self._text(r.here_text or (), w) if r.op != "<<<" else " ".join(self.fields(r.target, w))
                self.check_secret(text)
                fd = r.fd or "0"
                if fd == "0":
                    ctx = replace(ctx, piped=False, text=text, pipe_text=None, stdin_file=None)
                else:
                    local_fds[fd] = ("text", text)
                continue
            for target in self.fields(r.target, w):
                if (r.op in ("<&", ">&") and plain(target).rstrip("-").isdigit()) or target == "-":
                    dup_redirs.append((r, target))
                    continue
                if normalize(plain(target)).startswith(("/dev/tcp/", "/dev/udp/")):
                    self.note(deny("net.shell_socket", "critical", "Shell network redirection blocked.", target))
                if r.op in ("<", "<>", "<&"):
                    self.path(w, target, "read", "Input redirection")
                    fd = r.fd or "0"
                    if fd == "0":
                        in_file = target if r.op in ("<", "<>") else None
                        ctx = replace(ctx, piped=False, text=None, pipe_text=None, stdin_file=in_file)
                    elif r.op in ("<", "<>"):
                        bound = (
                            normalize(os.path.join(w.cwd, plain(target)))
                            if w.cwd and UNKNOWN not in target and not has_glob(target) and not normalize(plain(target)).startswith(("/dev/", "/proc/"))
                            else target
                        )
                        local_fds[fd] = ("file", bound)
                if r.op != "<" and r.op != "<&":
                    self.path(w, target, "write", "Output redirection")
                    if r.op in (">", ">|", "&>", ">&", "<>"):
                        self.overwrite(w, target, "Output redirection")
        for r, target in dup_redirs:
            if r.op == "<&":
                dst_fd = r.fd or "0"
                if target == "-":
                    if dst_fd == "0":
                        ctx = replace(ctx, piped=False, text=None, pipe_text=None, stdin_file=None)
                    else:
                        local_fds.pop(dst_fd, None)
                    continue
                src_fd = plain(target).rstrip("-")
                binding = local_fds.get(src_fd)
                if dst_fd == "0":
                    if binding is not None:
                        bkind, bval = binding
                        if bkind == "text":
                            ctx = replace(ctx, piped=False, text=bval, pipe_text=None, stdin_file=None)
                        else:
                            ctx = replace(ctx, piped=False, text=None, pipe_text=None, stdin_file=bval)
                    elif src_fd not in ("0", "1", "2"):
                        ctx = replace(ctx, piped=False, text=None, pipe_text=None, stdin_file=f"/dev/fd/{src_fd}")
                    else:
                        ctx = replace(ctx, piped=False, text=None, pipe_text=None, stdin_file=None)
                elif binding is not None:
                    local_fds[dst_fd] = binding
                if plain(target).endswith("-"):
                    local_fds.pop(src_fd, None)
        return ctx, tuple(sorted(local_fds.items()))

    def check_index(self, text: str) -> None:
        if _INDEX_CODE_RE.search(text):
            self.note(ask("obfuscation.arithmetic_value", "high", "A command hidden in an array index can run during arithmetic.", plain(text)))

    def is_program(self, name: str) -> bool:
        """A function with this name may exist only in a subshell, so the program can still run."""
        return self.is_known_command(name) or shutil.which(name) is not None

    def spend(self) -> None:
        self.budget -= 1
        if self.budget < 0:
            if self.only_session_callees:
                raise _Stop
            self.note(deny("parser.too_complex", "high", "Command has too many steps to check; fail-closed."))

    def _simple(self, node: Node, w: World, ctx: Ctx) -> tuple[Worlds, Worlds]:
        self.spend()
        before = replace(ctx, env=())
        self.inputs = (before,)
        ctx, new_fds = self._redirs(node.redirs, w, ctx)
        self.inputs = tuple(dict.fromkeys((before, replace(ctx, env=()))))
        env: dict[str, str] = {}
        words: list[Word] = list(node.parts)
        after = w
        while words and words[0].assign:
            name, append, subscripted, atoms = words.pop(0).assign  # type: ignore[misc]
            value = self._text(atoms, after)
            if append:
                value = (after.get(name) or UNKNOWN) + value
            self.check_index(value)
            env[name] = value
            after = after.set(name, UNKNOWN if subscripted else value)
        for name, value in env.items():
            self.check_env(name, value, w, alone=not words)
        argv = [f for word in words for f in self.fields(word, w)]
        expanded = " ".join([*env.values(), *argv])
        if expanded:
            self.check_secret(plain(expanded))
        for word in [*words, *(r.target for r in node.redirs)]:
            for atoms in word.alternatives:
                w = self._store_defaults(atoms, w)
                after = self._store_defaults(atoms, after)
        if not argv:
            return [after], [after]
        if argv == ["exec"]:
            w = replace(w, fds=new_fds)
            after = replace(after, fds=new_fds)
        if any(UNKNOWN in a for a in argv[1:]) and self._hidden_options(words, w):
            self.note(ask("obfuscation.dynamic_arguments", "medium", "An unknown value could add options or files to this command.", " ".join(map(plain, argv)).replace(UNKNOWN, "$?")))
        if argv[0] in _ARITH_BUILTINS:
            for text in argv[1:]:
                self.check_index(text)
        ctx = replace(ctx, env=tuple(env.items()))
        outs = [r for r in node.redirs if r.op in (">", ">>", ">|") and r.fd != "2"]
        if len(outs) == 1 and not any(r.op in ("<", "<>", "<&") for r in node.redirs):
            in_text = ctx.text if ctx.text is not None else ctx.pipe_text
            literal = self._literal_stdout(argv, in_text)
            if literal is not None:
                targets = self.fields(outs[0].target, w)
                if len(targets) == 1 and UNKNOWN not in targets[0] and not has_glob(targets[0]) and (w.cwd or targets[0].startswith("/")):
                    name = normalize(os.path.realpath(os.path.join(w.cwd or "/", plain(targets[0]))))
                    prev = self.texts.get(name)
                    if outs[0].op == ">>":
                        self.texts[name] = (prev + literal) if prev is not None else literal
                        self.unknown_writes.discard(name)
                    else:
                        self.texts[name] = literal
                        self.unknown_writes.discard(name)
                        if (prev is None or prev == literal) and name in self.writes:
                            self.writes.remove(name)  # known literal file content
        ok, bad = self.command(argv, w, ctx, env)
        self.split = False
        whole = [f for word in words for f in self.fields(word, w)]
        self.split = True
        if whole and len(whole) != len(argv):
            o, f = self.command(whole, w, ctx, env)
            ok, bad = ok + o, bad + f
        return ok, bad

    def record_python_inline_writes(self, w: World, code: str, argv: list[str]) -> None:
        """Mark literal write targets from an inline Python snippet as session-written with unknown content."""
        if not w.cwd:
            return
        for raw_target in _python_inline_write_targets(code, self.home, argv):
            real = normalize(os.path.realpath(os.path.join(w.cwd, raw_target)))
            if in_scope(real, self.ws, self.pol) and not is_own_temp(real, self.ws, self.pol):
                self.record_produced(real)


__all__: list[Any] = ["Evaluator", "World", "Ctx"]
