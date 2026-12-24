"""Checks for code passed inline to Python, Node, Perl, awk, sed and similar tools.

Known-dangerous primitives are denied. Everything that is not provably harmless asks: a list of bad
words alone is easy to dodge (``getattr(os, 'sys' + 'tem')``).
"""

from __future__ import annotations

import ast
import re
import sys

DANGER_RE = re.compile(
    r"\b(?:urllib|requests|httpx|aiohttp|http\.client|socket|subprocess|pty|ctypes|runpy|shutil\.rmtree"
    r"|os\.(?:remove|unlink|rmdir|removedirs|system|popen|environ|exec\w*|spawn\w*|posix_spawn\w*|fork|rename|replace))\b"
    r"|\b(?:child_process|execSync|spawnSync|execFile\w*|fs\.(?:rm|unlink|readFile|writeFile)\w*|net\.connect|Deno\.\w+)\b"
    r"|\b(?:b64decode|base64\.decode|fromCharCode|__import__|passthru|shell_exec|proc_open|create_subprocess\w*|os\.execute|rm_rf)\b"
    r"|\b(?:fetch|eval|exec|system|popen|open|unlink)\s*\("
    r"|/etc/(?:passwd|shadow|sudoers)|\.ssh\b|\.aws\b|\.env\b|id_rsa|id_ed25519|auth\.json|credentials\.json",
    re.I,
)

_SAFE_MODULES = frozenset(
    "json sys math re datetime time random string statistics decimal fractions itertools functools collections "
    "textwrap calendar uuid hashlib zlib binascii struct operator bisect heapq unicodedata colorsys platform".split()
)
_SAFE_SYS = frozenset("version version_info platform executable argv stdin stdout stderr maxsize exit byteorder path prefix".split())
_UNSAFE_NAMES = frozenset(
    "open exec eval compile getattr setattr delattr vars globals locals breakpoint input help memoryview super type".split()
)
# Reaching another module through an attribute (json.codecs.open) must not look harmless.
_MODULE_ATTRS = frozenset(sys.stdlib_module_names) - {"datetime", "time", "random", "string", "copy", "statistics"} | {
    "open", "modules", "system", "popen", "environ",
}


def python_is_harmless(code: str) -> bool:
    """True when the code only computes and prints, using a short list of modules."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    uses_format = False
    format_field = False
    for node in ast.walk(tree):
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
            uses_format |= node.attr in ("format", "format_map")
        elif isinstance(node, ast.Name):
            if node.id in _UNSAFE_NAMES or node.id.startswith("__"):
                return False
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            format_field |= bool(re.search(r"\{[^}]*[.\[]", node.value))
        elif isinstance(node, ast.alias) and node.name == "sys" and node.asname:
            return False
    return not (uses_format and format_field)


def javascript_is_harmless(code: str) -> bool:
    return not re.search(r"require|import|process|global|Function|constructor|prototype|Reflect|Bun|Deno|[\[\]\\`]", code)


def awk_risk(program: str) -> str | None:
    """Awk features that run commands, touch files, or read the environment."""
    text = re.sub(r'"(?:[^"\\]|\\.)*"', lambda m: '"' + "s" * (len(m.group(0)) - 2) + '"', program)
    for label, rx in (
        ("system()", r"\bsystem\s*\("),
        ("getline", r"\bgetline\b"),
        ("pipe", r"(?<!\|)\|(?!\|)&?"),
        ("file output", r"\bprintf?\b[^;}\n]*>"),
        ("environment", r"\bENVIRON\b"),
        ("extension", r"@\s*(?:load|include)"),
    ):
        if re.search(rx, text):
            return label
    return None


def sed_script_files(script: str) -> tuple[bool, list[tuple[str, str]]]:
    """Return (understood, [(command, file)]) for file and exec commands in a sed script."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(script)

    def delimited(pos: int, delim: str) -> int:
        in_class = False
        while pos < n:
            ch = script[pos]
            if ch == "\\":
                pos += 2
                continue
            if ch == "[" and not in_class:
                in_class = "]" in script[pos + 2 :]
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
