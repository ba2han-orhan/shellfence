"""Structural shell command parser with wrapper unwrapping and obfuscation detection."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

# Fixed-length, ReDoS-safe patterns for shell obfuscation signals.
_ANSI_HEX_RE = re.compile(r"\$'[^']*(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}|\\u[0-9a-fA-F]{4})[^']*'")
_IFS_RE = re.compile(r"(?:\$\{IFS\}|\$IFS\b)")
_PROC_SUB_RE = re.compile(r"[<>]\(")
_DANGEROUS_ENV_KEYS = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "PERL5OPT",
        "RUBYOPT",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_PARAMETERS",
        "GIT_EXEC_PATH",
    }
)
_SHELL_EXECUTABLES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"})
_SIMPLE_WRAPPERS = frozenset({"sudo", "command", "builtin", "nohup", "nice", "time", "exec"})
_MAX_UNWRAP_DEPTH = 4


@dataclass(frozen=True)
class Redirection:
    operator: str
    target: str


@dataclass
class ParsedSegment:
    raw: str
    tokens: list[str]
    executable: str
    args: list[str]
    env_assignments: dict[str, str] = field(default_factory=dict)
    redirections: list[Redirection] = field(default_factory=list)
    pipe_from_prev: bool = False
    pipe_to_next: bool = False
    nested_commands: list[str] = field(default_factory=list)
    parse_error: str | None = None


@dataclass
class ParseResult:
    raw: str
    segments: list[ParsedSegment]
    obfuscation_flags: list[str] = field(default_factory=list)
    parse_error: str | None = None


def _detect_unquoted_substitutions(command: str) -> list[str]:
    """Detect command/process substitutions and IFS tricks outside single quotes."""
    flags: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue

        if not in_single:
            if ch == "`":
                flags.append("backtick_substitution")
            elif ch == "$" and i + 1 < n and command[i + 1] == "(":
                flags.append("command_substitution")
            elif not in_double and ch in ("<", ">") and i + 1 < n and command[i + 1] == "(":
                flags.append("process_substitution")
        i += 1

    if _ANSI_HEX_RE.search(command):
        flags.append("ansi_c_escape")
    if not _is_only_inside_single_quotes(command, _IFS_RE):
        flags.append("ifs_manipulation")

    # Preserve order while deduplicating.
    return list(dict.fromkeys(flags))


def _is_only_inside_single_quotes(text: str, pattern: re.Pattern[str]) -> bool:
    """Return True if pattern has no matches outside single-quoted spans."""
    unquoted_parts: list[str] = []
    in_single = False
    escaped = False
    for ch in text:
        if escaped:
            if not in_single:
                unquoted_parts.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'":
            in_single = not in_single
            continue
        if not in_single:
            unquoted_parts.append(ch)
    return pattern.search("".join(unquoted_parts)) is None


def split_pipeline_segments(command: str) -> tuple[list[tuple[str, bool, bool]], str | None]:
    """Split shell command into (segment_text, pipe_from_prev, pipe_to_next) tuples."""
    raw_chunks: list[tuple[str, str]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            two = command[i : i + 2]
            if two in ("&&", "||", "|&"):
                raw_chunks.append(("".join(buf).strip(), two))
                buf = []
                i += 2
                continue
            if ch in (";", "|", "&", "\n"):
                # Keep redirection forms like 2>&1 or >&2 intact.
                if ch == "&" and buf and buf[-1] == ">":
                    buf.append(ch)
                    i += 1
                    continue
                if ch == "&" and i + 1 < n and command[i + 1] == ">":
                    buf.append(ch)
                    i += 1
                    continue
                raw_chunks.append(("".join(buf).strip(), ch))
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1

    if in_single or in_double or escaped:
        return [], "unterminated_quote_or_escape"

    tail = "".join(buf).strip()
    if tail:
        raw_chunks.append((tail, ""))

    segments: list[tuple[str, bool, bool]] = []
    prev_was_pipe = False
    for text, op in raw_chunks:
        is_pipe = op in ("|", "|&")
        if text:
            segments.append((text, prev_was_pipe, is_pipe))
        prev_was_pipe = is_pipe
    return segments, None


def _extract_redirections(tokens: list[str]) -> tuple[list[str], list[Redirection]]:
    """Separate output redirections (>, >>, >|, 1>, 2>, &>) from argv tokens."""
    cleaned: list[str] = []
    redirs: list[Redirection] = []
    redir_re = re.compile(r"^(?:[0-9]|&)?(>>|>\||>)(.*)$")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        m = redir_re.match(tok)
        if m:
            op = m.group(1)
            rest = m.group(2)
            if rest:
                if not rest.startswith("&"):
                    redirs.append(Redirection(operator=op, target=rest))
            elif i + 1 < len(tokens):
                nxt = tokens[i + 1]
                if not nxt.startswith("&"):
                    redirs.append(Redirection(operator=op, target=nxt))
                i += 1
            i += 1
            continue
        cleaned.append(tok)
        i += 1
    return cleaned, redirs


def _base_exec(token: str) -> str:
    return token.rsplit("/", 1)[-1]


def _unwrap_tokens(tokens: list[str]) -> tuple[list[str], dict[str, str], list[str]]:
    """Strip leading env assignments and transparent command wrappers."""
    env_map: dict[str, str] = {}
    nested: list[str] = []
    cur = list(tokens)

    for _ in range(8):
        if not cur:
            break
        # Leading KEY=VAL assignments
        while cur and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", cur[0]):
            k, v = cur[0].split("=", 1)
            env_map[k] = v
            cur = cur[1:]
        if not cur:
            break

        head = _base_exec(cur[0])
        if head == "env":
            idx = 1
            while idx < len(cur):
                tok = cur[idx]
                if tok in ("-i", "--ignore-environment", "-0", "--null", "-v", "--debug"):
                    idx += 1
                elif tok in ("-u", "--unset", "-C", "--chdir") and idx + 1 < len(cur):
                    idx += 2
                elif tok == "--":
                    idx += 1
                    break
                elif tok.startswith("-"):
                    idx += 1
                elif "=" in tok and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                    k, v = tok.split("=", 1)
                    env_map[k] = v
                    idx += 1
                else:
                    break
            cur = cur[idx:]
            continue

        if head in _SIMPLE_WRAPPERS:
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                flag = cur[idx]
                if head == "sudo" and flag in ("-u", "-g", "-C", "-h", "-p", "-r", "-t") and idx + 1 < len(cur):
                    idx += 2
                elif head == "nice" and flag == "-n" and idx + 1 < len(cur):
                    idx += 2
                elif flag == "--":
                    idx += 1
                    break
                else:
                    idx += 1
            cur = cur[idx:]
            continue

        if head == "timeout":
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                if cur[idx] in ("-k", "-s", "--kill-after", "--signal") and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
            # Skip duration argument
            if idx < len(cur):
                idx += 1
            cur = cur[idx:]
            continue

        if head == "stdbuf":
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                if cur[idx] in ("-i", "-o", "-e") and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
            cur = cur[idx:]
            continue

        break

    if cur:
        head = _base_exec(cur[0])
        # sh/bash/zsh -c "<nested>"
        if head in _SHELL_EXECUTABLES:
            for idx, tok in enumerate(cur[1:], start=1):
                if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                    if idx + 1 < len(cur):
                        nested.append(cur[idx + 1])
                    break
        # xargs <cmd ...>
        elif head == "xargs":
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                if cur[idx] in ("-I", "-n", "-L", "-P", "-d", "-E", "-s") and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
            if idx < len(cur):
                nested.append(" ".join(shlex.quote(t) for t in cur[idx:]))
        # find ... -exec <cmd ...> \;
        elif head == "find":
            for marker in ("-exec", "-execdir", "-ok", "-okdir"):
                if marker in cur:
                    m_idx = cur.index(marker) + 1
                    end_idx = m_idx
                    while end_idx < len(cur) and cur[end_idx] not in (";", "+"):
                        end_idx += 1
                    if end_idx > m_idx:
                        nested.append(" ".join(shlex.quote(t) for t in cur[m_idx:end_idx]))

    return cur, env_map, nested


def parse_command(command: str, _depth: int = 0) -> ParseResult:
    """Parse a shell command into normalized segments with nested unwrapping."""
    raw = command.strip()
    if not raw:
        return ParseResult(raw=raw, segments=[])

    obf_flags = _detect_unquoted_substitutions(raw)
    raw_segments, split_err = split_pipeline_segments(raw)
    if split_err:
        return ParseResult(
            raw=raw,
            segments=[],
            obfuscation_flags=obf_flags,
            parse_error=split_err,
        )

    parsed_segments: list[ParsedSegment] = []
    for seg_text, pipe_from, pipe_to in raw_segments:
        try:
            tokens = shlex.split(seg_text, posix=True)
        except ValueError:
            return ParseResult(
                raw=raw,
                segments=parsed_segments,
                obfuscation_flags=obf_flags,
                parse_error="shlex_parse_error",
            )
        if not tokens:
            continue

        arg_tokens, redirections = _extract_redirections(tokens)
        unwrapped, env_map, nested = _unwrap_tokens(arg_tokens)

        for key in env_map:
            if key in _DANGEROUS_ENV_KEYS or key == "PATH":
                obf_flags.append(f"dangerous_env:{key}")

        executable = _base_exec(unwrapped[0]) if unwrapped else ""
        args = unwrapped[1:] if len(unwrapped) > 1 else []

        seg = ParsedSegment(
            raw=seg_text,
            tokens=unwrapped,
            executable=executable,
            args=args,
            env_assignments=env_map,
            redirections=redirections,
            pipe_from_prev=pipe_from,
            pipe_to_next=pipe_to,
            nested_commands=nested,
        )
        parsed_segments.append(seg)

        if _depth < _MAX_UNWRAP_DEPTH:
            for child_cmd in nested:
                child = parse_command(child_cmd, _depth=_depth + 1)
                obf_flags.extend(child.obfuscation_flags)
                if child.parse_error and not seg.parse_error:
                    seg.parse_error = child.parse_error
                parsed_segments.extend(child.segments)

    return ParseResult(
        raw=raw,
        segments=parsed_segments,
        obfuscation_flags=list(dict.fromkeys(obf_flags)),
    )
