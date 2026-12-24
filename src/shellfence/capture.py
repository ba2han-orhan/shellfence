"""What a command substitution prints, when that can be known without running it.

The result is exact text, text with SAFE parts (a number, a date, a commit id), or UNKNOWN. A command
that is not listed here is UNKNOWN, and the rules then treat its output like any unchecked value.
"""

from __future__ import annotations

import ast
import os
import re
from typing import TYPE_CHECKING

from .parser import SAFE, UNKNOWN, Node, has_glob, plain

if TYPE_CHECKING:
    from .evaluator import Evaluator, World

_PLAIN_SUM_RE = re.compile(r"[0-9\s+\-*()]{1,200}")
_DATE_FIELD_RE = re.compile(r"%[-_0^#]?[0-9]*(:{0,3}[A-Za-z%])")
_PRINTF_RE = re.compile(r"%(?:[0 ]?[0-9]{0,3}[dxXou]|s|%)")
_REVISION_RE = re.compile(r"(?:HEAD|@)(?:[~^][0-9]*)*")


def sum_value(text: str) -> str:
    """Result of an arithmetic expression whose variables are already filled in."""
    if _PLAIN_SUM_RE.fullmatch(text) and "**" not in text:
        try:
            value = _add(ast.parse(text.strip(), mode="eval").body)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return SAFE
        if abs(value) < 1 << 62:
            return str(value)
    return SAFE


def _add(node: ast.AST) -> int:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.UnaryOp):
        value = _add(node.operand)
        return -value if isinstance(node.op, ast.USub) else value
    if isinstance(node, ast.BinOp):
        a, b = _add(node.left), _add(node.right)
        return a + b if isinstance(node.op, ast.Add) else a - b if isinstance(node.op, ast.Sub) else a * b
    raise ValueError("not a sum")


def literal_output(ev: "Evaluator", node: Node, w: "World") -> str:
    """Output of a checked command without its final newlines, as $( ) returns it."""
    if len(node.parts) != 1 or node.parts[0][1]:
        return UNKNOWN if node.parts else ""
    andor = node.parts[0][0]
    if len(andor.parts) != 1:
        return UNKNOWN
    stages: list[Node] = andor.parts[0][1].parts
    argvs = [_argv(ev, stage, w) for stage in stages]
    last = argvs[-1]
    if last is None:
        return UNKNOWN
    if _counts(last) or _line_numbers(argvs) or _checksum(argvs):
        return SAFE
    if len(stages) > 1:
        return UNKNOWN
    here = [r for r in stages[0].redirs if r.op in ("<<", "<<-")]
    if last == ["cat"] and here and here[-1] is stages[0].redirs[-1]:
        return ev._text(here[-1].here_text or (), w).rstrip("\n")
    if any(r.op in ("<<", "<<-", "<<<", "<", "<>", "<&") for r in stages[0].redirs):
        return UNKNOWN
    return _known(ev, last, w).rstrip("\n")


def _argv(ev: "Evaluator", node: Node, w: "World") -> list[str] | None:
    """Words of a simple command that writes to stdout, else None."""
    if node.kind != "simple" or any(r.op not in ("<", "<<", "<<-", "<<<") and r.fd != "2" for r in node.redirs):
        return None
    if any(word.assign for word in node.parts[:1]):
        return None
    argv = [f for word in node.parts for f in ev.fields(word, w)]
    if not argv or argv[0] in ev.funcs or any(has_glob(a) for a in argv):
        return None
    return argv


def _counts(argv: list[str]) -> bool:
    """The command prints one or more numbers, whatever its input is."""
    exe, args = argv[0], argv[1:]
    if exe == "wc":  # with a file operand it also prints the file name
        return all(re.fullmatch(r"-[clmwL]+", a) for a in args)
    if exe in ("grep", "egrep", "fgrep"):
        flags = [a for a in args if a.startswith("-") and a != "-"]
        words = [a for a in args if not a.startswith("-")]
        if any(UNKNOWN in a for a in args):
            return False
        return len(words) in (1, 2) and all(re.fullmatch(r"-[ciEFvwx]+", a) for a in flags) and any("c" in a for a in flags)
    return False


def _line_numbers(argvs: list[list[str] | None]) -> bool:
    """grep -n pattern [file] | head -1 | cut -d: -f1"""
    if len(argvs) < 2 or argvs[-1] not in (["cut", "-d:", "-f1"], ["cut", "-d", ":", "-f1"], ["cut", "-d", ":", "-f", "1"], ["cut", "-f1", "-d:"]):
        return False
    k = len(argvs) - 2
    while k > 0 and argvs[k] and argvs[k][0] in ("head", "tail"):  # type: ignore[index]
        if not all(re.fullmatch(r"-n?[0-9]*|[0-9]+", a) for a in argvs[k][1:]):  # type: ignore[index]
            return False
        k -= 1
    first = argvs[k]
    if not first or first[0] not in ("grep", "egrep", "fgrep") or any(UNKNOWN in a for a in first):
        return False
    flags = [a for a in first[1:] if a.startswith("-")]
    words = [a for a in first[1:] if not a.startswith("-")]
    return len(words) in (1, 2) and all(re.fullmatch(r"-[niEFvwx]+|-m[0-9]+", a) for a in flags) and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) for a in flags)


def _checksum(argvs: list[list[str] | None]) -> bool:
    """sha256sum file | cut -d' ' -f1"""
    if len(argvs) < 2 or not argvs[-2] or not re.fullmatch(r"(?:md5|b2|sha[0-9]+)sum", argvs[-2][0]):
        return False
    return argvs[-1] in (["cut", "-d", " ", "-f1"], ["cut", "-d ", "-f1"], ["cut", "-d", " ", "-f", "1"], ["cut", "-f1", "-d "], ["awk", "{print $1}"])


def _known(ev: "Evaluator", argv: list[str], w: "World") -> str:
    exe, args = argv[0], argv[1:]
    if exe == "echo":
        return _echo(args)
    if exe == "printf":
        return _printf(args)
    if exe == "pwd" and not args:
        return w.lcwd or UNKNOWN
    if exe == "date":
        return _date(args)
    if exe == "seq":
        return SAFE if args and all(re.fullmatch(f"-?[0-9.{SAFE}]+|-w", a) for a in args) else UNKNOWN
    if exe in ("nproc", "whoami", "arch", "hostname") and not args:
        return SAFE
    if exe in ("id", "uname") and all(re.fullmatch(r"-[ugnsrm]+", a) for a in args) and (args or exe == "uname"):
        return SAFE
    if exe in ("basename", "dirname") and len(args) == 1 and args[0] and args[0][0] != "-" and UNKNOWN not in args[0]:
        text = args[0].rstrip("/")
        return "/" if not text else text.rsplit("/", 1)[-1] if exe == "basename" else os.path.dirname(text).rstrip("/") or ("/" if text[0] == "/" else ".")
    if exe == "git":
        return _git(ev, args, w)
    return UNKNOWN


def _echo(args: list[str]) -> str:
    if args[:1] == ["-n"]:
        args = args[1:]
    text = " ".join(args)
    # Shells disagree about backslashes and options, and zsh expands =name.
    if "\\" in text or (args and args[0].startswith("-")) or any(a.startswith("=") for a in args):
        return UNKNOWN
    return text


def _printf(args: list[str]) -> str:
    if not args or args[0].startswith("-"):
        return UNKNOWN
    text = args[0][:-2] if args[0].endswith("\\n") else args[0]
    values = args[1:]
    if "\\" in text or UNKNOWN in text or "%" in _PRINTF_RE.sub("", text):
        return UNKNOWN
    if len([f for f in _PRINTF_RE.findall(text) if f != "%%"]) != len(values):
        return UNKNOWN
    todo = iter(values)

    def fill(m: re.Match[str]) -> str:
        if m.group(0) == "%%":
            return "%"
        value = next(todo)
        return value if m.group(0) == "%s" else SAFE

    return _PRINTF_RE.sub(fill, text)


def _date(args: list[str]) -> str:
    out = SAFE
    k = 0
    while k < len(args):
        a = args[k]
        k += 1
        if a in ("-d", "--date"):
            k += 1
        elif a.startswith("+"):
            out = a[1:]
        elif not re.fullmatch(r"-u|--utc|-R|-I[a-z]*|--iso-8601(?:=[a-z]+)?|-d.+|--date=.*", a, re.S):
            return UNKNOWN

    def field(m: re.Match[str]) -> str:
        kind = m.group(1)
        return "%" if kind == "%" else f"{SAFE}/{SAFE}/{SAFE}" if kind == "D" else UNKNOWN if kind in "xEO" else SAFE

    return out if out == SAFE else _DATE_FIELD_RE.sub(field, out)


def _git(ev: "Evaluator", args: list[str], w: "World") -> str:
    if args == ["rev-parse", "--show-toplevel"]:
        folder = w.cwd
        if folder is None or ev.tree_changed or any(n in ("GIT_DIR", "GIT_WORK_TREE", "GIT_CEILING_DIRECTORIES") for n, _ in w.vars):
            return UNKNOWN
        while not os.path.lexists(os.path.join(folder, ".git")):
            if folder in ("/", ""):
                return UNKNOWN
            folder = os.path.dirname(folder)
        return folder
    if args[:1] == ["-C"]:
        args = args[2:]
    sub, rest = (args[0], args[1:]) if args else ("", [])
    # A revision that does not exist is printed back unchanged, so only HEAD itself is accepted.
    if sub == "rev-parse":
        names = [a for a in rest if not a.startswith("-")]
        flags = [a for a in rest if a.startswith("-")]
        if len(names) == 1 and _REVISION_RE.fullmatch(plain(names[0])) and all(re.fullmatch(r"--short(?:=[0-9]+)?|--verify|-q|--quiet", a) for a in flags):
            return SAFE
    if sub == "merge-base" and not any(a.startswith("-") for a in rest):
        return SAFE
    if sub == "rev-list" and not any(UNKNOWN in a for a in rest) and all(re.fullmatch(r"--count|--all|--no-merges|-n?[0-9]+|--(?:since|until|before|after)=.*", a, re.S) for a in rest if a.startswith("-")):
        return SAFE
    return UNKNOWN
