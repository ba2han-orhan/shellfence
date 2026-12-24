"""Shell lexer and recursive-descent parser producing a small syntax tree.

The parser understands the constructs that decide *which* commands run and *which* words they
receive: quoting, line continuations, comments, redirections, here-documents, brace expansion,
parameter expansion, pipelines, lists, and compound commands. Anything it does not understand
raises ``ShellSyntaxError`` so that callers can fail closed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Union

# Private-use characters mark the parts of an expanded word that are not plain text.
UNKNOWN = "\ue000"  # value cannot be determined statically
G_STAR, G_QUEST, G_BRACKET = "\ue001", "\ue002", "\ue003"  # active (unquoted) glob characters
# Unknown but harmless text such as a number, a date, or a commit id: it holds no slash, quote, or
# shell syntax and cannot be an option (a negative number is the only case with a leading dash).
SAFE = "\ue004"
_ACTIVATE = str.maketrans({"*": G_STAR, "?": G_QUEST, "[": G_BRACKET})
_DEACTIVATE = str.maketrans({G_STAR: "*", G_QUEST: "?", G_BRACKET: "[", SAFE: "0"})

MAX_COMMAND_LENGTH = 100_000
_MAX_BRACE_WORDS = 256
_MAX_NESTING = 40
_MAX_CLOSE_TRIES = 64
_ARITH_CHARS = frozenset("+-*/%<>=!&|^~?:,()#[]@. \t_")

_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?)=")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_META = frozenset(" \t\n|&;()<>")


class ShellSyntaxError(ValueError):
    """The command could not be parsed; callers must fail closed."""


class ObfuscationError(ShellSyntaxError):
    """A construct whose result cannot be inspected before execution."""


@dataclass(frozen=True)
class Var:
    name: str
    # "" for plain, ":-" for default, ":=" for default that is also stored, ":+" for alternate, "#" for
    # a length, "$(" for command substitution, "$((" for arithmetic, "?" for anything else
    op: str
    alt: tuple[Any, ...]
    quoted: bool
    node: Any = None  # the parsed command of a command substitution


Atom = Union[tuple[str, bool], Var]  # (character, quoted) or a parameter expansion


@dataclass
class Word:
    alternatives: list[list[Atom]]  # one entry per brace-expansion result
    literal: str | None  # text when the word is fully unquoted and static, else None
    assign: tuple[str, bool, bool, list[Atom]] | None = None  # name, append, subscripted, value


@dataclass
class Redir:
    op: str
    target: Word
    here_text: list[Atom] | None = None
    fd: str = ""  # number written in front, as in 2>


@dataclass(eq=False)
class Node:
    kind: str
    parts: list[Any] = field(default_factory=list)
    redirs: list[Redir] = field(default_factory=list)
    name: str = ""
    words: list[Word] = field(default_factory=list)  # expanded by the shell, but not arguments
    subs: list["Node"] = field(default_factory=list)  # on the root: every command substitution in the text


def activate_globs(text: str) -> str:
    return text.translate(_ACTIVATE)


def plain(text: str) -> str:
    """Turn active glob markers back into ordinary characters, and harmless text into a digit."""
    return text.translate(_DEACTIVATE)


def has_glob(text: str) -> bool:
    return G_STAR in text or G_QUEST in text or G_BRACKET in text


# --------------------------------------------------------------------------- lexer


_ANSI_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}


class _Lexer:
    def __init__(self, text: str, depth: int = 0, subs: list[Node] | None = None, memo: dict[Any, Any] | None = None) -> None:
        if depth > _MAX_NESTING:
            raise ShellSyntaxError("nesting_too_deep")
        self.s = text
        self.n = len(text)
        self.i = 0
        self.depth = depth
        self.pending: list[tuple[Redir, str, bool, bool]] = []
        self.subs: list[Node] = [] if subs is None else subs  # shared by all nested lexers
        self.memo: dict[Any, Any] = {} if memo is None else memo  # shared by lexers of the same text

    def _nested(self, text: str) -> "_Lexer":
        return _Lexer(text, self.depth + 1, self.subs)

    # -- expansions

    def _ansi(self) -> list[Atom]:
        """Decode $'...' starting just after the opening quote."""
        out: list[Atom] = []
        s = self.s
        while True:
            if self.i >= self.n:
                raise ShellSyntaxError("unterminated_quote_or_escape")
            ch = s[self.i]
            self.i += 1
            if ch == "'":
                return out
            if ch != "\\":
                out.append((ch, True))
                continue
            if self.i >= self.n:
                raise ShellSyntaxError("unterminated_quote_or_escape")
            e = s[self.i]
            self.i += 1
            if e in _ANSI_SIMPLE:
                out.append((_ANSI_SIMPLE[e], True))
                continue
            m = None
            if e == "x":
                m = re.compile(r"[0-9a-fA-F]{1,2}").match(s, self.i)
            elif e == "u":
                m = re.compile(r"[0-9a-fA-F]{1,4}").match(s, self.i)
            elif e == "U":
                m = re.compile(r"[0-9a-fA-F]{1,8}").match(s, self.i)
            elif e in "01234567":
                self.i -= 1
                m = re.compile(r"[0-7]{1,3}").match(s, self.i)
            elif e == "c":
                raise ObfuscationError("ansi_c_escape")
            if m is None:
                out.append((e, True))
                continue
            self.i = m.end()
            code = int(m.group(0), 8 if e in "01234567" else 16)
            # Printable characters never need a numeric escape: this only hides text.
            if 0x20 <= code < 0x7F or code == 0 or code > 0x10FFFF:
                raise ObfuscationError("ansi_c_escape")
            out.append((chr(code), True))

    def _dollar(self, quoted: bool) -> list[Atom]:
        """Parse an expansion; self.i points at '$'."""
        s = self.s
        nxt = s[self.i + 1 : self.i + 2]
        if nxt == "(":
            if s.startswith("((", self.i + 1):
                self.i += 1
                atoms = self._arith()
                if atoms is not None:
                    return [Var("", "$((", tuple(atoms), quoted)]
                self.i -= 1
            return [Var("", "$(", (), quoted, self._command_sub())]
        if nxt == "'" and not quoted:
            self.i += 2
            return self._ansi() or [("", True)]
        if nxt == '"' and not quoted:
            self.i += 1
            return []
        if nxt == "[":
            end = s.find("]", self.i)
            if end < 0:
                raise ShellSyntaxError("unterminated_expansion")
            body = s[self.i : end]
            if "`" in body or "$(" in body:
                raise ObfuscationError("command_substitution")
            self.i = end + 1
            return [Var("?", "?", (), quoted)]
        if nxt == "{":
            return [self._braced(quoted)]
        m = _NAME_RE.match(s, self.i + 1)
        if m:
            self.i = m.end()
            name = m.group(0)
        elif nxt and nxt in "@*#?$!-0123456789":
            self.i += 2
            name = nxt
        else:
            self.i += 1
            return [("$", True)]
        if name == "IFS":
            raise ObfuscationError("ifs_manipulation")
        return [Var(name, "", (), quoted)]

    def _command_sub(self) -> Node:
        """Parse $( ... ) with self.i at '$'; the command is checked like any other."""
        start = self.i
        if start not in self.memo:
            inner = _Lexer(self.s, self.depth + 1, self.subs, self.memo)
            inner.i = start + 2
            node = inner.closed_program()
            self.subs.append(node)
            self.memo[start] = (node, inner.i)
        node, self.i = self.memo[start]
        if self.pending and "\n" in self.s[start : self.i]:
            raise ShellSyntaxError("heredoc_in_substitution")
        return node  # type: ignore[no-any-return]

    def _backticks(self) -> Node:
        """Parse `...` with self.i at the opening backtick."""
        start = self.i
        end = self.s.find("`", start + 1)
        if end < 0:
            raise ShellSyntaxError("unterminated_quote_or_escape")
        body = self.s[start + 1 : end]
        if "\\" in body or (self.pending and "\n" in body):
            raise ObfuscationError("backtick_substitution")  # shells remove these backslashes differently
        if start not in self.memo:
            node = _Parser(self._nested(body).tokens()).program()
            self.subs.append(node)
            self.memo[start] = node
        self.i = end + 1
        return self.memo[start]  # type: ignore[no-any-return]

    def _arith(self, loop: bool = False) -> list[Atom] | None:
        """Parse (( ... )) at self.i; None (and no movement) when it is not plain arithmetic."""
        start = self.i
        key = ("((", start)
        if key not in self.memo:
            self.memo[key] = self._arith_body(loop)
            if self.memo[key] is not None:
                self.memo[key] = (self.memo[key], self.i)
        if self.memo[key] is None:
            self.i = start
            return None
        atoms, self.i = self.memo[key]
        return atoms  # type: ignore[no-any-return]

    def _arith_body(self, loop: bool) -> list[Atom] | None:
        s = self.s
        out: list[Atom] = []
        depth = 0
        limit = self.i + 2000
        self.i += 2
        while self.i < min(self.n, limit):
            ch = s[self.i]
            if ch == "$":
                out.extend(self._dollar(True))
                continue
            if ch == ")" and depth == 0:
                self.i += 2
                return out if s[self.i - 1 : self.i] == ")" else None
            if not (ch in _ARITH_CHARS or (ch == ";" and loop) or (ch.isascii() and ch.isalnum())):
                return None
            depth += (ch == "(") - (ch == ")")
            out.append((ch, True))
            self.i += 1
        return None

    def _braced(self, quoted: bool) -> Var:
        key = ("{", self.i, quoted)
        if key not in self.memo:
            self.memo[key] = (self._braced_body(quoted), self.i)
        var, self.i = self.memo[key]
        return var  # type: ignore[no-any-return]

    def _braced_body(self, quoted: bool) -> Var:
        s = self.s
        j = self.i + 2
        depth = 1
        q = ""
        while j < self.n:
            ch = s[j]
            if ch == "\\" and q != "'":
                j += 2
                continue
            if q:
                if ch == q:
                    q = ""
            elif ch in "'\"":
                q = ch
            elif ch == "{" and s[j - 1] == "$":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth or j >= self.n:
            raise ShellSyntaxError("unterminated_expansion")
        body = s[self.i + 2 : j]
        self.i = j + 1
        if re.fullmatch(r"#[A-Za-z_]\w*(?:\[[@*]\])?", body):
            return Var(body[1:], "#", (), quoted)
        m = _NAME_RE.match(body)
        name = m.group(0) if m else body[:1]
        rest = body[m.end() :] if m else body[1:]
        if name == "IFS":
            raise ObfuscationError("ifs_manipulation")
        if m and not rest:
            return Var(name, "", (), quoted)
        if not m and not rest and name in "@*#?$!-0123456789":
            return Var(name, "", (), quoted)
        for op in (":-", ":=", "-", "=", ":+", "+"):
            if rest.startswith(op):
                alt = tuple(self._nested(rest[len(op) :]).fragment(heredoc=quoted))
                return Var(name, ":+" if "+" in op else ":=" if "=" in op else ":-", alt, quoted)
        # Substitutions run even inside operators that are otherwise opaque here.
        return Var(name or "?", "?", tuple(self._nested(body).fragment(heredoc=False)), quoted)

    def fragment(self, heredoc: bool) -> list[Atom]:
        """Lex the whole text as one word body (no metacharacters)."""
        out: list[Atom] = []
        while self.i < self.n:
            ch = self.s[self.i]
            if ch == "`":
                out.append(Var("", "$(", (), heredoc, self._backticks()))
            elif ch == "$":
                out.extend(self._dollar(heredoc))
            elif ch == "\\" and self.i + 1 < self.n:
                e = self.s[self.i + 1]
                self.i += 2
                if e == "\n":
                    continue
                if heredoc and e not in "$`\\":
                    out.append(("\\", True))
                out.append((e, True))
            elif not heredoc and ch == "'":
                self.i += 1
                self._single(out)
            elif not heredoc and ch == '"':
                self.i += 1
                self._double(out)
            else:
                out.append((ch, heredoc))
                self.i += 1
        return out

    def _single(self, out: list[Atom]) -> None:
        end = self.s.find("'", self.i)
        if end < 0:
            raise ShellSyntaxError("unterminated_quote_or_escape")
        # An empty '' still makes a word: grep $x'' file has an empty pattern.
        out.extend((c, True) for c in self.s[self.i : end] or ("",))
        self.i = end + 1

    def _double(self, out: list[Atom]) -> None:
        s = self.s
        start = self.i
        while True:
            if self.i >= self.n:
                raise ShellSyntaxError("unterminated_quote_or_escape")
            ch = s[self.i]
            if ch == '"':
                if self.i == start:
                    out.append(("", True))
                self.i += 1
                return
            if ch == "`":
                out.append(Var("", "$(", (), True, self._backticks()))
                continue
            if ch == "$":
                out.extend(self._dollar(True))
                continue
            if ch == "\\" and self.i + 1 < self.n:
                e = s[self.i + 1]
                self.i += 2
                if e == "\n":
                    continue
                if e not in '$`"\\':
                    out.append(("\\", True))
                out.append((e, True))
                continue
            out.append((ch, True))
            self.i += 1

    # -- words and tokens

    def word(self) -> Word | None:
        """Read one word at self.i, or None when a metacharacter is next."""
        s = self.s
        out: list[Atom] = []
        started = False
        simple = True
        start = self.i
        while self.i < self.n:
            ch = s[self.i]
            if ch in _META:
                if ch == "(" and simple and out and _ASSIGN_RE.fullmatch("".join(a[0] for a in out)):  # type: ignore[index]
                    out.append((UNKNOWN, True))
                    out.extend(self._array())
                    simple = False
                    continue
                break
            started = True
            if ch == "\\":
                if self.i + 1 >= self.n:
                    raise ShellSyntaxError("unterminated_quote_or_escape")
                e = s[self.i + 1]
                self.i += 2
                if e != "\n":
                    out.append((e, True))
                    simple = False
            elif ch == "'":
                self.i += 1
                simple = False
                self._single(out)
            elif ch == '"':
                self.i += 1
                simple = False
                self._double(out)
            elif ch == "`":
                simple = False
                out.append(Var("", "$(", (), False, self._backticks()))
            elif ch == "$":
                simple = False
                out.extend(self._dollar(False))
            else:
                out.append((ch, False))
                self.i += 1
        if not started or (not out and simple):
            # Only a line continuation was consumed.
            if self.i > start and self.i < self.n and s[self.i] not in _META:
                return self.word()
            return None
        literal = "".join(a[0] for a in out) if simple else None  # type: ignore[index]
        assign = _assignment(out)
        try:
            # An argument such as if={a,b} looks like an assignment but is still expanded.
            alts = _brace_expand(out)
        except ShellSyntaxError:
            if not assign:
                raise
            alts = [[(UNKNOWN, True)]]
        return Word(alternatives=alts, literal=literal, assign=assign)

    def _array(self) -> list[Atom]:
        """Read ( ... ) after name=; returns the expansions inside, which the shell performs."""
        out: list[Atom] = []
        self.i += 1
        while True:
            self._blank(newlines=True)
            if self.i >= self.n:
                raise ShellSyntaxError("unterminated_array")
            if self.s[self.i] == ")":
                self.i += 1
                return out
            item = self.word()
            if item is None:
                raise ShellSyntaxError("bad_array")
            out.extend(a for atoms in item.alternatives for a in atoms if isinstance(a, Var))

    def _blank(self, newlines: bool = False) -> None:
        s = self.s
        while self.i < self.n:
            ch = s[self.i]
            if ch in " \t" or (newlines and ch == "\n"):
                self.i += 1
            elif ch == "\\" and s[self.i + 1 : self.i + 2] == "\n":
                self.i += 2
            elif ch == "#":
                end = s.find("\n", self.i)
                self.i = self.n if end < 0 else end
            else:
                return

    def _heredocs(self) -> None:
        for redir, delim, strip, quoted in self.pending:
            lines: list[str] = []
            while self.i < self.n:
                end = self.s.find("\n", self.i)
                end = self.n if end < 0 else end
                line = self.s[self.i : end]
                self.i = min(self.n, end + 1)
                if strip:
                    line = line.lstrip("\t")
                if line == delim:
                    break
                lines.append(line)
            body = "\n".join(lines) + "\n"
            if quoted:
                redir.here_text = [(c, True) for c in body]
            else:
                redir.here_text = self._nested(body).fragment(heredoc=True)
        self.pending.clear()

    def _redir(self) -> Redir:
        s = self.s
        ops = ("&>>", "<<<", "<<-", "&>", "<<", "<&", "<>", ">>", ">|", ">&", "<", ">")
        op = next(o for o in ops if s.startswith(o, self.i))
        self.i += len(op)
        if op in ("<", ">") and s[self.i : self.i + 1] == "(":
            raise ObfuscationError("process_substitution")
        if op in (">", ">>") and s[self.i : self.i + 1] in ("!", "|"):
            self.i += 1  # zsh spelling of >|
        self._blank()
        start = self.i
        target = self.word()
        if target is None:
            raise ShellSyntaxError("missing_redirection_target")
        redir = Redir(op, target)
        if op in ("<<", "<<-"):
            raw = s[start : self.i]
            if any(isinstance(a, Var) for a in target.alternatives[0]):
                raise ShellSyntaxError("dynamic_heredoc_delimiter")
            delim = "".join(a[0] for a in target.alternatives[0])  # type: ignore[index]
            self.pending.append((redir, delim, op == "<<-", any(c in raw for c in "'\"\\")))
        return redir

    def closed_program(self) -> Node:
        """Parse up to the ')' that ends a command substitution."""
        return self.tokens(closing=True)[0][1]  # type: ignore[no-any-return]

    def tokens(self, closing: bool = False) -> list[tuple[str, Any]]:
        s = self.s
        out: list[tuple[str, Any]] = []
        depth = tries = 0
        while True:
            self._blank()
            if self.i >= self.n:
                if closing:
                    raise ShellSyntaxError("unterminated_substitution")
                if self.pending:
                    self._heredocs()
                return out
            ch = s[self.i]
            if ch == "\n":
                self.i += 1
                out.append(("op", "\n"))
                if self.pending:
                    self._heredocs()
                continue
            if ch in "<>" or s.startswith("&>", self.i):
                out.append(("redir", self._redir()))
                continue
            if s.startswith("((", self.i):
                loop = bool(out) and out[-1][0] == "word" and out[-1][1].literal == "for"  # for ((a; b; c))
                atoms = self._arith(loop)
                if atoms is not None:
                    out.append(("arith", Word([[Var("", "$((", tuple(atoms), True)]], None)))
                    continue
            if closing and ch == ")":
                # The first ')' after a complete command ends it; 'case x in a)' is not complete.
                if depth == 0:
                    tries += 1
                    if tries > _MAX_CLOSE_TRIES:
                        raise ShellSyntaxError("nesting_too_deep")
                    try:
                        node = _Parser(out).program()
                    except ShellSyntaxError:
                        pass
                    else:
                        if self.pending:
                            raise ShellSyntaxError("heredoc_in_substitution")
                        self.i += 1
                        return [("program", node)]
                depth = max(0, depth - 1)
            elif ch == "(":
                depth += 1
            if ch in _META:
                for op in (";;&", "&&", "||", "|&", ";;", ";&", ";|", "|", "&", ";", "(", ")"):
                    if s.startswith(op, self.i):
                        self.i += len(op)
                        out.append(("op", op))
                        break
                continue
            w = self.word()
            if w is None:
                continue
            if self.i < self.n and s[self.i] in "<>" and w.literal is not None:
                if w.literal.isdigit() or re.fullmatch(r"\{[A-Za-z_]\w*\}", w.literal):
                    redir = self._redir()
                    redir.fd = w.literal
                    out.append(("redir", redir))
                    continue
            out.append(("word", w))


def _assignment(atoms: list[Atom]) -> tuple[str, bool, bool, list[Atom]] | None:
    head: list[str] = []
    for k, atom in enumerate(atoms):
        if isinstance(atom, Var) or atom[1]:
            return None
        head.append(atom[0])
        if atom[0] == "=":
            m = _ASSIGN_RE.fullmatch("".join(head))
            return (m.group(1), bool(m.group(3)), bool(m.group(2)), atoms[k + 1 :]) if m else None
        if k > 200:
            return None
    return None


def _brace_expand(atoms: list[Atom]) -> list[list[Atom]]:
    opens = sum(1 for a in atoms if a == ("{", False))
    if not opens:
        return [atoms]
    if opens > 32:
        raise ShellSyntaxError("brace_expansion_limit")
    out: list[list[Atom]] = []
    todo = [atoms]
    while todo:
        cur = todo.pop()
        hit = _first_brace(cur)
        if hit is None:
            out.append(cur)
        else:
            start, end, items = hit
            todo.extend(cur[:start] + item + cur[end + 1 :] for item in reversed(items))
        if len(out) + len(todo) > _MAX_BRACE_WORDS:
            raise ShellSyntaxError("brace_expansion_limit")
    return out


def _first_brace(atoms: list[Atom]) -> tuple[int, int, list[list[Atom]]] | None:
    for start, atom in enumerate(atoms):
        if atom != ("{", False):
            continue
        depth = 0
        cuts = [start]
        for j in range(start, len(atoms)):
            a = atoms[j]
            if a == ("{", False):
                depth += 1
            elif a == (",", False) and depth == 1:
                cuts.append(j)
            elif a == ("}", False):
                depth -= 1
                if depth == 0:
                    cuts.append(j)
                    if len(cuts) > 2:
                        return start, j, [atoms[x + 1 : y] for x, y in zip(cuts, cuts[1:])]
                    body = atoms[start + 1 : j]
                    if not any(isinstance(b, Var) for b in body):
                        seq = _sequence("".join(b[0] for b in body))  # type: ignore[index]
                        if seq is not None:
                            return start, j, [[(c, True) for c in item] for item in seq]
                    break
    return None


def _sequence(body: str) -> list[str] | None:
    m = re.fullmatch(r"(-?\d{1,9})\.\.(-?\d{1,9})(?:\.\.(-?\d{1,9}))?", body)
    if m:
        lo, hi, step = int(m.group(1)), int(m.group(2)), abs(int(m.group(3) or 1)) or 1
    elif re.fullmatch(r"[A-Za-z]\.\.[A-Za-z]", body):
        lo, hi, step = ord(body[0]), ord(body[3]), 1
    else:
        return None
    if abs(hi - lo) // step >= _MAX_BRACE_WORDS:
        raise ShellSyntaxError("brace_expansion_limit")
    values = range(lo, hi + 1, step) if lo <= hi else range(lo, hi - 1, -step)
    return [str(v) if m else chr(v) for v in values]


# --------------------------------------------------------------------------- parser


_CLOSERS = frozenset({"then", "else", "elif", "fi", "do", "done", "esac", "}"})


class _Parser:
    def __init__(self, tokens: list[tuple[str, Any]]) -> None:
        self.t = tokens
        self.p = 0
        self.depth = 0

    def _op(self, *ops: str) -> bool:
        return self.p < len(self.t) and self.t[self.p][0] == "op" and self.t[self.p][1] in ops

    def _kw(self, *words: str) -> bool:
        return self.p < len(self.t) and self.t[self.p][0] == "word" and self.t[self.p][1].literal in words

    def _expect_kw(self, word: str) -> None:
        if not self._kw(word):
            raise ShellSyntaxError(f"expected_{word}")
        self.p += 1

    def _skip_nl(self) -> None:
        while self._op("\n"):
            self.p += 1

    def program(self) -> Node:
        node = self.list_()
        if self.p < len(self.t):
            raise ShellSyntaxError("unexpected_token")
        return node

    def list_(self, required: bool = False) -> Node:
        items: list[tuple[Node, bool]] = []
        while True:
            while self._op("\n", ";"):
                self.p += 1
            if self.p >= len(self.t) or self._op(")", ";;", ";&", ";;&", ";|") or self._kw(*_CLOSERS):
                break
            node = self.and_or()
            background = self._op("&")
            items.append((node, background))
            if self._op("&", ";", "\n"):
                self.p += 1
            else:
                break
        if required and not items:
            raise ShellSyntaxError("empty_compound")
        return Node("list", items)

    def and_or(self) -> Node:
        parts: list[tuple[str, Node]] = [("", self.pipeline())]
        while self._op("&&", "||"):
            op = self.t[self.p][1]
            self.p += 1
            self._skip_nl()
            parts.append((op, self.pipeline()))
        return Node("andor", parts)

    def pipeline(self) -> Node:
        while self._kw("!", "time"):
            timed = self._kw("time")
            self.p += 1
            if timed and self._kw("-p"):
                self.p += 1
        cmds = [self.command()]
        while self._op("|", "|&"):
            self.p += 1
            self._skip_nl()
            cmds.append(self.command())
        return Node("pipe", cmds)

    def _redirs(self, node: Node) -> Node:
        while self.p < len(self.t) and self.t[self.p][0] == "redir":
            node.redirs.append(self.t[self.p][1])
            self.p += 1
        return node

    def command(self) -> Node:
        self.depth += 1
        if self.depth > _MAX_NESTING:
            raise ShellSyntaxError("nesting_too_deep")
        try:
            return self._command()
        finally:
            self.depth -= 1

    def _command(self) -> Node:
        if self.p >= len(self.t):
            raise ShellSyntaxError("missing_command")
        kind, val = self.t[self.p]
        if kind == "arith":
            self.p += 1
            return self._redirs(Node("test", words=[val]))
        if self._op("("):
            self.p += 1
            body = self.list_(required=True)
            if not self._op(")"):
                raise ShellSyntaxError("unclosed_subshell")
            self.p += 1
            return self._redirs(Node("sub", [body]))
        if kind == "op":
            raise ShellSyntaxError("unexpected_operator")
        lit = val.literal if kind == "word" else None
        if lit == "{":
            self.p += 1
            body = self.list_(required=True)
            self._expect_kw("}")
            return self._redirs(Node("group", [body]))
        if lit == "if":
            return self._if()
        if lit in ("while", "until"):
            self.p += 1
            cond = self.list_(required=True)
            return self._redirs(Node("loop", [cond, self._do_group()], name=lit))
        if lit in ("for", "select"):
            return self._for()
        if lit == "case":
            return self._case()
        if lit == "function":
            self.p += 1
            name = self._name()
            if self._op("("):
                self.p += 1
                if not self._op(")"):
                    raise ShellSyntaxError("bad_function")
                self.p += 1
            self._skip_nl()
            return Node("func", [self.command()], name=name)
        if lit == "coproc":
            self.p += 1
            nxt = self.t[self.p + 1 : self.p + 2]
            if nxt and (nxt[0] == ("op", "(") or (nxt[0][0] == "word" and nxt[0][1].literal == "{")):
                if not self._kw("{"):
                    self.p += 1  # coproc NAME compound
            return Node("sub", [self.command()])
        if lit == "[[":
            words: list[Word] = []
            while not self._kw("]]"):
                words += self._any_word()
                self.p += 1
                if self.p >= len(self.t):
                    raise ShellSyntaxError("unclosed_test")
            self.p += 1
            return self._redirs(Node("test", words=words))
        if lit in _CLOSERS or lit == "in":
            raise ShellSyntaxError("unexpected_keyword")
        if kind == "word" and self.t[self.p + 1 : self.p + 2] == [("op", "(")]:
            name = self._name()
            self.p += 1
            if not self._op(")"):
                raise ShellSyntaxError("unexpected_parenthesis")
            self.p += 1
            self._skip_nl()
            return Node("func", [self.command()], name=name)

        node = Node("simple")
        while self.p < len(self.t):
            kind, val = self.t[self.p]
            if kind == "word":
                node.parts.append(val)
            elif kind == "redir":
                node.redirs.append(val)
            else:
                break
            self.p += 1
        if self._op("("):
            raise ShellSyntaxError("unexpected_parenthesis")
        return node

    def _any_word(self) -> list[Word]:
        kind, val = self.t[self.p]
        return [val] if kind in ("word", "arith") else [val.target] if kind == "redir" else []

    def _name(self) -> str:
        if self.p >= len(self.t) or self.t[self.p][0] != "word" or self.t[self.p][1].literal is None:
            raise ShellSyntaxError("bad_name")
        self.p += 1
        return str(self.t[self.p - 1][1].literal)

    def _do_group(self) -> Node:
        while self._op("\n", ";"):
            self.p += 1
        if self._kw("{"):
            self.p += 1
            body = self.list_(required=True)
            self._expect_kw("}")
            return body
        self._expect_kw("do")
        body = self.list_(required=True)
        self._expect_kw("done")
        return body

    def _if(self) -> Node:
        branches: list[tuple[Node, Node]] = []
        other: Node | None = None
        self.p += 1
        while True:
            cond = self.list_(required=True)
            self._expect_kw("then")
            branches.append((cond, self.list_(required=True)))
            if self._kw("elif"):
                self.p += 1
                continue
            if self._kw("else"):
                self.p += 1
                other = self.list_(required=True)
            self._expect_kw("fi")
            return self._redirs(Node("if", [branches, other]))

    def _for(self) -> Node:
        self.p += 1
        if self.p < len(self.t) and self.t[self.p][0] == "arith":
            head = self._any_word()
            self.p += 1
            return self._redirs(Node("for", [None, self._do_group()], name="_", words=head))
        name = self._name()
        words: list[Word] | None = None
        self._skip_nl()
        if self._kw("in"):
            self.p += 1
            words = []
            while self.p < len(self.t) and self.t[self.p][0] == "word":
                words.append(self.t[self.p][1])
                self.p += 1
            if not self._op(";", "\n"):
                raise ShellSyntaxError("bad_for")
        return self._redirs(Node("for", [words, self._do_group()], name=name))

    def _case(self) -> Node:
        self.p += 1
        if self.p >= len(self.t) or self.t[self.p][0] != "word":
            raise ShellSyntaxError("bad_case")
        words = self._any_word()
        self.p += 1
        self._skip_nl()
        self._expect_kw("in")
        bodies: list[Node] = []
        while True:
            self._skip_nl()
            if self._kw("esac"):
                self.p += 1
                return self._redirs(Node("case", bodies, words=words))
            if self._op("("):
                self.p += 1
            while self.p < len(self.t) and (self.t[self.p][0] == "word" or self._op("|")):
                words += self._any_word()
                self.p += 1
            if not self._op(")"):
                raise ShellSyntaxError("bad_case")
            self.p += 1
            bodies.append(self.list_())
            if self._op(";;", ";&", ";;&", ";|"):
                self.p += 1
            elif not self._kw("esac"):
                raise ShellSyntaxError("bad_case")


def parse_command(command: str) -> Node:
    """Parse a shell command into a syntax tree or raise ``ShellSyntaxError``."""
    if len(command) > MAX_COMMAND_LENGTH:
        raise ShellSyntaxError("command_too_long")
    if any(c == "\0" or "\ud800" <= c <= "\udfff" or UNKNOWN <= c <= SAFE for c in command):
        raise ShellSyntaxError("invalid_character")
    try:
        lexer = _Lexer(command)
        root = _Parser(lexer.tokens()).program()
        root.subs = lexer.subs
        return root
    except RecursionError:
        raise ShellSyntaxError("nesting_too_deep") from None
