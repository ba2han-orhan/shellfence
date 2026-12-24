"""Abstract interpreter: walks the syntax tree and checks every command that could run.

A ``World`` is one possible shell state (directory and variables). Where the outcome of a command
is not known, both outcomes are followed, so a decision holds for every path through the script.
The worst decision wins; ``ask`` never hides a later ``deny``.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, replace
from typing import Any, Iterable

from .capture import literal_output, sum_value
from .model import RANK, Decision, Policy, allow, ask, deny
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
    parse_command,
    plain,
)
from .paths import Kind, access_decision, normalize
from .rules import Rules
from .secrets import blocking_findings

_MAX_WORLDS = 24
_MAX_COMMANDS = 3000
_MAX_TEXT_DEPTH = 6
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
        return replace(self, vars=tuple(sorted(items.items())))


Worlds = list[World]


@dataclass(frozen=True)
class Ctx:
    piped: bool = False  # stdin comes from another command
    text: str | None = None  # stdin is this literal text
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
    )


class Evaluator(Rules):
    def __init__(self, workspace: str, policy: Policy) -> None:
        self.ws = workspace
        self.pol = policy
        self.worst = allow()
        self.budget = _MAX_COMMANDS
        self.funcs: dict[str, list[Node]] = {}
        self.active: list[str] = []
        self.trees: dict[tuple[str, tuple[str, ...]], str | None] = {}
        self.tree_changed = False  # directories may have moved since the check started
        self.home = os.path.expanduser("~")
        self.split = True  # bash splits an unquoted $x into words, zsh does not
        self.inputs: tuple[Ctx, ...] = (Ctx(),)  # what a command substitution may find on its stdin
        self.captured: dict[tuple[Any, ...], str] = {}
        self.seen: set[Node] = set()  # command substitutions that were checked

    # -- entry points

    def run(self, command: str, cwd: str) -> Decision:
        try:
            self.check_secret(command)
            self.run_text(command, [World(cwd, cwd)], Ctx())
        except _Stop:
            pass
        except RecursionError:
            return deny("parser.fail_closed", "high", "Command is nested too deeply; fail-closed.", command[:120])
        return self.worst

    def run_text(self, text: str, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        """Evaluate shell source: the command itself or a string handed to another shell."""
        if ctx.depth > _MAX_TEXT_DEPTH:
            self.note(deny("parser.fail_closed", "high", "Shells nested too deeply; fail-closed.", text[:120]))
        if UNKNOWN in text:
            self.note(deny("obfuscation.dynamic_script", "critical", "Script text depends on a value that cannot be checked.", text.replace(UNKNOWN, "$?")[:120]))
        try:
            tree = parse_command(plain(text))
        except ObfuscationError as exc:
            self.note(deny(f"obfuscation.{exc}", "critical", f"Shell obfuscation or dynamic execution blocked ({exc}).", text[:120]))
        except ShellSyntaxError as exc:
            self.note(deny("parser.fail_closed", "high", f"Command could not be safely parsed ({exc}); fail-closed.", text[:120]))
        result = self.exec(tree, worlds, ctx)
        for node in tree.subs:
            if node not in self.seen:  # not reached above: check it with nothing known about the state
                self.seen.add(node)
                self.exec(node, [World(None, None)], replace(ctx, depth=ctx.depth + 1))
        return result

    def note(self, dec: Decision | None) -> None:
        if dec and RANK[dec.action] > RANK[self.worst.action]:
            self.worst = dec
            if dec.action == "deny":
                raise _Stop

    def path(self, w: World, text: str, kind: Kind, verb: str, subtree: bool = False) -> None:
        text = re.sub(f"^{SAFE}+(?=/)", UNKNOWN, text)  # a failed command prints nothing: "$(id -u)/x" is then /x
        self.note(access_decision(text, kind, w.cwd, self.ws, self.pol, subtree=subtree, verb=verb))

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
            ctx = self._redirs(node.redirs, w, ctx)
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

    def _pipe(self, node: Node, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        if len(node.parts) == 1:
            return self.exec(node.parts[0], worlds, ctx)
        ok = bad = worlds
        for k, part in enumerate(node.parts):
            ok, bad = self.exec(part, worlds, replace(ctx, piped=True, text=None) if k else ctx)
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
        self.call(node.name, worlds, ctx)  # check the body even if the call is hidden
        return worlds, worlds

    def call(self, name: str, worlds: Worlds, ctx: Ctx) -> tuple[Worlds, Worlds]:
        if name in self.active:
            self.note(ask("exec.recursive_function", "medium", f"Function {name} calls itself.", name))
            return worlds, worlds
        self.active.append(name)
        ok: Worlds = []
        bad: Worlds = []
        for body in self.funcs[name]:
            o, f = self.exec(body, worlds, ctx)
            ok += o
            bad += f
        self.active.pop()
        return _merge(ok), _merge(bad)

    # -- simple commands

    def _redirs(self, redirs: list[Redir], w: World, ctx: Ctx) -> Ctx:
        for r in redirs:
            if r.op in ("<<", "<<-", "<<<"):
                text = self._text(r.here_text or (), w) if r.op != "<<<" else " ".join(self.fields(r.target, w))
                self.check_secret(text)
                ctx = replace(ctx, piped=False, text=text)
                continue
            for target in self.fields(r.target, w):
                if r.op in ("<&", ">&") and plain(target).rstrip("-").isdigit() or target == "-":
                    continue
                if normalize(plain(target)).startswith(("/dev/tcp/", "/dev/udp/")):
                    self.note(deny("net.shell_socket", "critical", "Shell network redirection blocked.", target))
                if r.op in ("<", "<>", "<&"):
                    self.path(w, target, "read", "Input redirection")
                    ctx = replace(ctx, piped=False, text=None)
                if r.op != "<" and r.op != "<&":
                    self.path(w, target, "write", "Output redirection")
        return ctx

    def check_index(self, text: str) -> None:
        if _INDEX_CODE_RE.search(text):
            self.note(ask("obfuscation.arithmetic_value", "high", "A command hidden in an array index can run during arithmetic.", plain(text)))

    def is_program(self, name: str) -> bool:
        """A function with this name may exist only in a subshell, so the program can still run."""
        return self.is_known_command(name) or shutil.which(name) is not None

    def spend(self) -> None:
        self.budget -= 1
        if self.budget < 0:
            self.note(deny("parser.too_complex", "high", "Command has too many steps to check; fail-closed."))

    def _simple(self, node: Node, w: World, ctx: Ctx) -> tuple[Worlds, Worlds]:
        self.spend()
        before = replace(ctx, env=())
        self.inputs = (before,)
        ctx = self._redirs(node.redirs, w, ctx)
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
        if any(UNKNOWN in a for a in argv[1:]) and self._hidden_options(words, w):
            self.note(ask("obfuscation.dynamic_arguments", "medium", "An unknown value could add options or files to this command.", " ".join(map(plain, argv)).replace(UNKNOWN, "$?")))
        if argv[0] in _ARITH_BUILTINS:
            for text in argv[1:]:
                self.check_index(text)
        ctx = replace(ctx, env=tuple(env.items()))
        ok, bad = self.command(argv, w, ctx, env)
        self.split = False
        whole = [f for word in words for f in self.fields(word, w)]
        self.split = True
        if whole and len(whole) != len(argv):
            o, f = self.command(whole, w, ctx, env)
            ok, bad = ok + o, bad + f
        return ok, bad


__all__: list[Any] = ["Evaluator", "World", "Ctx"]
