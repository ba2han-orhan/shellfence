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
from .paths import is_within_workspace, normalize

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
        return _pipe_output(ev, stages, argvs, w) if ev.session_script else UNKNOWN
    return _stage0_output(ev, stages[0], last, w).rstrip("\n")


def _stage0_output(ev: "Evaluator", stage: Node, argv: list[str], w: "World") -> str:
    """Output of a single pipeline stage (including simple cat/head here-doc and here-string)."""
    here = [r for r in stage.redirs if r.op in ("<<", "<<-")]
    if argv == ["cat"] and here and here[-1] is stage.redirs[-1]:
        return ev._text(here[-1].here_text or (), w)
    if ev.session_script:
        hs = [r for r in stage.redirs if r.op == "<<<"]
        if hs and hs[-1] is stage.redirs[-1]:
            raw = " ".join(ev.fields(hs[-1].target, w)) + "\n"
            if argv == ["cat"]:
                return raw
            if argv in (["head", "-1"], ["head", "-n", "1"], ["head", "-n1"]):
                return raw.split("\n", 1)[0]
    if any(r.op in ("<<", "<<-", "<<<", "<", "<>", "<&") for r in stage.redirs):
        return UNKNOWN
    return _known(ev, argv, w)


def _pipe_output(ev: "Evaluator", stages: list[Node], argvs: list[list[str] | None], w: "World") -> str:
    """Output of a literal pipeline composed of simple pure text filters (cat, rev, head -1)."""
    if any(a is None for a in argvs):
        return UNKNOWN
    val = _stage0_output(ev, stages[0], argvs[0], w)  # type: ignore[arg-type]
    if UNKNOWN in val or SAFE in val:
        return UNKNOWN
    for stage, argv in zip(stages[1:], argvs[1:]):
        if any(r.op in ("<<", "<<-", "<<<", "<", "<>", "<&") for r in stage.redirs):
            return UNKNOWN
        if argv == ["cat"]:
            continue
        if argv == ["rev"]:
            val = "\n".join(line[::-1] for line in val.split("\n"))
            continue
        if argv in (["head", "-1"], ["head", "-n", "1"], ["head", "-n1"]):
            val = val.split("\n", 1)[0]
            continue
        return UNKNOWN
    return val.rstrip("\n")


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
    if exe == "command":
        if args[:1] == ["--"]:
            args = args[1:]
        if args[:1] == ["echo"]:
            return _echo(args[1:])
        return UNKNOWN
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
    if exe in ("basename", "dirname"):
        dargs = args[1:] if args[:1] == ["--"] else args
        if len(dargs) == 1 and dargs[0] and dargs[0][0] != "-" and UNKNOWN not in dargs[0]:
            text = dargs[0].rstrip("/")
            return "/" if not text else text.rsplit("/", 1)[-1] if exe == "basename" else os.path.dirname(text).rstrip("/") or ("/" if text[0] == "/" else ".")
        return UNKNOWN
    if exe == "git":
        return _git(ev, args, w)
    if exe == "mktemp":
        return _mktemp(ev, args, w)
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


def _mktemp(ev: "Evaluator", args: list[str], w: "World") -> str:
    """Path created by mktemp when its parent directory is known to be /tmp or inside the workspace."""
    if any(UNKNOWN in a or has_glob(a) for a in args):
        return UNKNOWN
    explicit_dir: str | None = None
    use_tmpdir = False
    pos: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        i += 1
        if tok == "--":
            pos.extend(args[i:])
            break
        if tok in ("-d", "-u", "-q", "--directory", "--dry-run", "--quiet"):
            continue
        if tok == "-t":
            use_tmpdir = True
            continue
        if tok == "--tmpdir":
            use_tmpdir = True
            continue
        if tok.startswith("--tmpdir="):
            explicit_dir = tok.split("=", 1)[1]
            use_tmpdir = True
            continue
        if tok == "-p":
            if i >= len(args):
                return UNKNOWN
            explicit_dir = args[i]
            i += 1
            use_tmpdir = True
            continue
        if tok.startswith("-p") and len(tok) > 2:
            explicit_dir = tok[2:]
            use_tmpdir = True
            continue
        if tok == "--suffix":
            if i >= len(args):
                return UNKNOWN
            i += 1
            continue
        if tok.startswith("--suffix="):
            continue
        if tok.startswith("-") and len(tok) > 1 and all(ch in "duqt" for ch in tok[1:]):
            if "t" in tok[1:]:
                use_tmpdir = True
            continue
        if tok.startswith("-"):
            return UNKNOWN
        pos.append(tok)
    if len(pos) > 1:
        return UNKNOWN
    target_dir: str | None
    if explicit_dir is not None:
        target_dir = explicit_dir
    elif pos and "/" in pos[0]:
        if ".." in pos[0].split("/"):
            return UNKNOWN
        target_dir = os.path.dirname(pos[0]) or "."
    elif pos and not use_tmpdir:
        target_dir = w.cwd
    else:
        tmpdir = w.get("TMPDIR")
        if tmpdir is not None:
            if UNKNOWN in tmpdir:
                return UNKNOWN
            target_dir = plain(tmpdir) or "/tmp"
        else:
            target_dir = "/tmp"
    if not target_dir:
        return UNKNOWN
    if not target_dir.startswith("/"):
        if w.cwd is None:
            return UNKNOWN
        target_dir = os.path.join(w.cwd, plain(target_dir))
    norm_dir = normalize(target_dir)
    if norm_dir == "/tmp" or norm_dir.startswith("/tmp/"):
        return f"{norm_dir.rstrip('/')}/sf_mktemp_{SAFE}"
    real_dir = normalize(os.path.realpath(norm_dir))
    if is_within_workspace(real_dir, ev.ws):
        return f"{real_dir.rstrip('/')}/sf_mktemp_{SAFE}"
    return UNKNOWN
