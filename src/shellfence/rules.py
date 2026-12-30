"""Rules for individual commands: which arguments are files, programs, or network targets."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Iterable

from .interpreters import ALWAYS_BAD_RE, DANGER_RE, awk_risk, extract_script_actions, javascript_is_harmless, python_file_use, python_is_harmless, sed_script_files
from .launchers import _RUNNERS, Launchers
from .model import ask, deny
from .packages import _VALUED, Packages
from .parser import SAFE, UNKNOWN, activate_globs, has_glob, plain
from .paths import check_sensitive_path, expand_glob, find_sensitive_in_tree, glob_name_matches, in_scope, is_own_temp, is_within_workspace, normalize, pattern_hits_secret

if TYPE_CHECKING:
    from .evaluator import Ctx, World

_SHELLS = frozenset("sh bash zsh dash ksh mksh ash fish rbash csh tcsh".split())
_SHELL_RE = re.compile(r"(?:sh|bash|zsh|dash|ksh|mksh|ash|fish|rbash|csh|tcsh)(?:-[0-9][0-9.]*|[0-9]+(?:\.[0-9]+)*)?")


def _is_shell(name: str) -> bool:
    return name in _SHELLS or bool(_SHELL_RE.fullmatch(name))
_DESTRUCTIVE = frozenset(
    "wipefs fdisk sfdisk cfdisk sgdisk gdisk parted shred shutdown reboot poweroff halt telinit init iptables ip6tables nft "
    "useradd usermod userdel groupadd groupdel passwd chpasswd visudo crontab at batch mke2fs mkswap blkdiscard hdparm "
    "cryptsetup lvremove vgremove pvremove zpool insmod rmmod modprobe".split()
)
_TEXT_ONLY = frozenset(
    "echo printf test [ true false : exit return break continue basename dirname which type hash kill sleep date seq expr "
    "whoami id uname pwd jobs wait shift set ulimit umask tput clear history read mapfile readarray getopts unset let "
    "true pgrep pkill ps df free uptime nproc arch hostname tty yes local".split()
)
# name -> (short options with a value, long options with a value, leading non-file operands)
_READERS: dict[str, tuple[str, tuple[str, ...], int]] = {
    "head": ("nc", ("lines", "bytes"), 0),
    "tail": ("ncs", ("lines", "bytes", "pid", "sleep-interval"), 0),
    "cut": ("dfbc", ("delimiter", "fields", "bytes", "characters"), 0),
    "base64": ("w", ("wrap",), 0),
    "base32": ("w", ("wrap",), 0),
    "basenc": ("w", ("wrap",), 0),
    "xxd": ("clgso", (), 0),
    "hexdump": ("nse", (), 0),
    "od": ("AtjNwS", ("address-radix", "format", "skip-bytes", "read-bytes", "strings"), 0),
    "strings": ("net", ("bytes", "radix", "encoding"), 0),
    "nl": ("bdfhilnsvw", (), 0),
    "ls": ("IwT", ("ignore", "width", "hide", "tabsize"), 0),
    "stat": ("c", ("format", "printf"), 0),
    "fold": ("w", ("width",), 0),
    "fmt": ("wpg", ("width", "prefix", "goal"), 0),
    "pr": ("DhlNoSsWw", (), 0),
    "paste": ("d", ("delimiters",), 0),
    "diff": ("ULxIW", ("exclude", "label", "ignore-matching-lines", "width"), 0),
    "shuf": ("nio", ("head-count", "input-range", "output"), 0),
    "join": ("aevjt12o", (), 0),
    "tr": ("", (), 2),
    "jq": ("", ("indent",), 1),
    "yq": ("", ("indent",), 1),
    "du": ("dBtX", ("max-depth", "block-size", "threshold", "exclude"), 0),
    "tree": ("LPIo", ("filelimit",), 0),
    **{
        n: ("", (), 0)
        for n in "cat tac rev less more zcat bzcat xzcat zless bat batcat comm cmp wc file expand unexpand column readlink realpath "
        "md5sum sha1sum sha256sum sha512sum cksum b2sum sum look iconv".split()
    },
}
_METADATA_ONLY = frozenset("wc ls stat file du md5sum sha1sum sha256sum sha512sum cksum touch chmod echo basename dirname realpath".split())
_WRITERS = frozenset("unlink rmdir mv cp install touch truncate tee ln chmod chown chgrp mkdir mkfifo mknod dd split csplit patch rsync".split())
_COMPRESSORS = frozenset("gzip gunzip bzip2 bunzip2 xz unxz zstd unzstd lzma lz4 compress".split())
_SEARCH = frozenset("grep egrep fgrep zgrep rg ag ack".split())
# Checks under these names only read: outside the workspace they are free unless the path looks private.
PURE_READS = frozenset({*_READERS, *_SEARCH, "sed", "gsed", "awk", "gawk", "mawk", "nawk", "sort", "find", "cp", "cd", "Input redirection", "Python file"}) - {
    "less", "more", "zless", "bat", "batcat", "ag", "ack", "yq", "file"  # they can start a pager, edit in place, or write a cache
}
# Folders that a package manager or a cache creates again.
OWN_PROGRAM = os.path.realpath(os.path.join(os.path.dirname(__file__), "../../bin/shellfence"))
REGENERABLE = frozenset("node_modules __pycache__ .venv .pytest_cache .mypy_cache .ruff_cache .tox .nox .next .nuxt .turbo .parcel-cache".split())
# Every file these commands change is named in their arguments.
_VISIBLE = PURE_READS | _TEXT_ONLY | frozenset("cd pushd popd mkdir touch chmod rm rmdir unlink tee truncate export declare typeset readonly alias trap printf".split())
_GIT_READS = frozenset("status log show diff rev-parse ls-files blame shortlog describe rev-list merge-base cat-file ls-tree grep".split())
_LOCAL_URL_RE = re.compile(r"(?:https?://)?(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#][^@\\\s\x00-\x1f]*)?", re.I)
_CURL_ENV = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "CURL_HOME", "XDG_CONFIG_HOME", "HOME", "NETRC", "CURL_CA_BUNDLE", "SSLKEYLOGFILE"})
_HTTP = frozenset("curl wget http https xh httpie".split())
_NET_DENY_RE = re.compile(r"(?:nc|ncat|netcat)(?:\..+)?|socat|scp|sftp|telnet|ftp|tftp|lftp")
_NET_ASK = frozenset(
    "ssh aria2c lynx links elinks w3m dig nslookup host drill whois mail mailx sendmail mutt aws gsutil gcloud az rclone s3cmd "
    "azcopy croc wormhole magic-wormhole ngrok cloudflared websocat mosh rsh rlogin".split()
)
_EDITORS = frozenset("vi vim nvim view ex ed emacs nano gdb lldb".split())
_PYTHON_RE = re.compile(r"(?:python|pypy)[0-9.]*[a-z]?")
_SCRIPT_LANGS = frozenset("node nodejs bun deno perl ruby php lua luajit Rscript osascript tclsh guile".split())
_LOADER_ENV = frozenset(
    "LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH BASH_ENV ENV PROMPT_COMMAND PS4 SHELLOPTS "
    "BASHOPTS ZDOTDIR PATH PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONINSPECT PYTHONBREAKPOINT NODE_OPTIONS NODE_PATH PERL5OPT "
    "PERL5LIB PERL5DB RUBYOPT RUBYLIB JAVA_TOOL_OPTIONS _JAVA_OPTIONS LESSOPEN LESSCLOSE GIT_SSH GIT_SSH_COMMAND GIT_ASKPASS "
    "SSH_ASKPASS GIT_EXEC_PATH GIT_EXTERNAL_DIFF GIT_PROXY_COMMAND GIT_TEMPLATE_DIR RUSTC_WRAPPER MAKEFILES".split()
)
_PAGER_ENV = frozenset("PAGER GIT_PAGER MANPAGER EDITOR VISUAL GIT_EDITOR GIT_SEQUENCE_EDITOR BROWSER SYSTEMD_PAGER".split())
_PLAIN_PAGERS = frozenset(("", "cat", "less", "more", "true", ":", "vi", "vim", "nvim", "nano"))
_GIT_EXEC_CONFIG_RE = re.compile(
    r"alias\.|pager\.|credential|url\.|include|filter\.|(?:diff|merge)\..*(?:command|cmd|driver|external|textconv)|diff\.external"
    r"|(?:difftool|mergetool|browser|man)\..*(?:cmd|path)|gpg\..*(?:program|command)|gpg\.program|sequence\.editor|init\.templatedir"
    r"|interactive\.difffilter|sendemail\.(?:sendmailcmd|tocmd|cccmd|headercmd)|(?:web|help)\.browser"
    r"|core\.(?:sshcommand|fsmonitor|hookspath|pager|editor|askpass|gitproxy|worktree|attributesfile|alternaterefscommand)"
    r"|(?:uploadpack|remote|protocol|submodule)\..*(?:hook|uploadpack|receivepack|allow|update|proxy)",
    re.I,
)
# Environment variables that decide where a program writes.
_WRITE_ENV_RE = re.compile(r"TMPDIR|TMP|TEMP|HISTFILE|LESSHISTFILE|SQLITE_HISTORY|PYTHONPYCACHEPREFIX|GIT_INDEX_FILE|GIT_OBJECT_DIRECTORY|GIT_TRACE\w*|SSLKEYLOGFILE")
# Long options whose value is text, a pattern, or a name, never a file that is opened.
_TEXT_OPTIONS = frozenset(
    "exclude include include-dir exclude-dir glob iglob regexp grep author committer message format pretty date since until after before "
    "label color colour header user-agent referer url request data-raw form-string sort delimiter field-separator output-delimiter "
    "separator transform xform strip-components owner group mode chown chmod prefix suffix replace expression type trailer fixup squash "
    "contains no-contains points-at branches tags remotes line-prefix src-prefix dst-prefix word-diff-regex ignore-matching-lines ignore "
    "hide arg argjson time-style from map-path-prefix filter user password proxy".split()
)
# git subcommand -> (short options with a value, files read, files written, long options with other values)
_GIT_DIFF = ("SGLl", "", "output", "format pretty grep author committer since until after before date line-prefix src-prefix dst-prefix")
_GIT_FILES: dict[str, tuple[str, str, str, str]] = {
    "commit": ("mFCct", "F file t template pathspec-from-file", "", "message author date fixup squash reuse-message reedit-message trailer cleanup"),
    "tag": ("mFu", "F file", "", "message local-user cleanup sort format points-at contains no-contains merged no-merged trailer"),
    "notes": ("mFCc", "F file", "", "message reuse-message reedit-message ref"),
    "merge": ("mFsX", "F file", "", "message strategy strategy-option into-name cleanup"),
    "archive": ("o", "add-file", "o output", "format prefix remote exec add-virtual-file mtime"),
    "blame": ("LS", "S contents ignore-revs-file", "", "date"),
    "annotate": ("LS", "S contents ignore-revs-file", "", "date"),
    "grep": ("efmABC", "f", "", "max-depth threads max-count context after-context before-context"),
    "fast-export": ("", "import-marks import-marks-if-exists", "export-marks", "signed-tags tag-of-filtered-object refspec"),
    "fast-import": ("", "import-marks import-marks-if-exists", "export-marks export-pack-edges", "date-format"),
    "credential-store": ("", "", "file", ""),
    "init": ("b", "template", "separate-git-dir", "initial-branch object-format shared ref-format"),
    "clone": ("obcuj", "template reference reference-if-able", "separate-git-dir", "origin branch config upload-pack depth jobs filter"),
    "worktree": ("bB", "", "", "reason orphan expire"),
    "apply": ("pC", "", "build-fake-ancestor", "directory exclude include whitespace"),
    "read-tree": ("", "exclude-per-directory", "index-output", "prefix"),
    "add": ("", "pathspec-from-file", "", "chmod"),
    "rm": ("", "pathspec-from-file", "", ""),
    "stash": ("m", "pathspec-from-file", "", "message"),
    "checkout": ("bB", "pathspec-from-file", "", "orphan conflict"),
    "switch": ("cC", "", "", "orphan create force-create conflict"),
    "restore": ("s", "pathspec-from-file", "", "source conflict"),
    "reset": ("", "pathspec-from-file", "", ""),
    "bundle": ("", "", "", "version filter"),
    "config": ("f", "blob", "", "file type default value comment"),
    "hash-object": ("t", "", "", "path"),
    "format-patch": ("ovSGLl", "signature-file", "o output output-directory", "subject-prefix start-number signature suffix in-reply-to to cc base"),
    **{name: _GIT_DIFF for name in "diff log show whatchanged diff-tree diff-index diff-files range-diff".split()},
}
_SQLITE_SAFE_DOT = frozenset(
    ".tables .schema .fullschema .mode .headers .header .dump .indexes .indices .databases .show .width .separator .nullvalue .timer "
    ".stats .help .quit .exit .changes .bail .echo .explain .eqp .print .prompt .limit .timeout .version .dbinfo .dbtotxt .sha3sum".split()
)

# wrapper -> (options with a value, options without, operands before the command)
_WRAPPERS: dict[str, tuple[frozenset[str], frozenset[str], int]] = {
    k: (frozenset(v.split()), frozenset(b.split()), n)
    for k, (v, b, n) in {
        "sudo": ("-u -g -h -p -r -t -T -U -C --user --group --host --prompt --role --type --close-from", "-E -H -n -S -k -b -i -s -A -P --preserve-env --set-home --non-interactive --stdin --login --background", 0),
        "doas": ("-u -C", "-n -s -L", 0),
        "pkexec": ("--user", "--disable-internal-agent", 0),
        "nohup": ("", "", 0),
        "noglob": ("", "", 0),
        "nocorrect": ("", "", 0),
        "builtin": ("", "", 0),
        "command": ("", "-p", 0),
        "exec": ("-a", "-c -l", 0),
        "nice": ("-n --adjustment", "", 0),
        "ionice": ("-c -n --class --classdata", "-t --ignore", 0),
        "time": ("-f -o --format --output", "-p -v -a --portability --verbose --append", 0),
        "timeout": ("-k -s --kill-after --signal", "-v --verbose --foreground --preserve-status", 1),
        "stdbuf": ("-i -o -e --input --output --error", "", 0),
        "setsid": ("", "-w -c -f --wait --ctty --fork", 0),
        "chrt": ("-T -P -D", "-o -f -r -b -i -d -R -a -v --other --fifo --rr --batch --idle", 1),
        "taskset": ("", "-c -a --cpu-list --all-tasks", 1),
        "setarch": ("", "-R -v --addr-no-randomize", 0),
        "linux32": ("", "-R", 0),
        "linux64": ("", "-R", 0),
        "prlimit": ("-p --pid", "--noheadings --raw --verbose", 0),
        "unshare": ("-S -G --setuid --setgid --root --wd", "-r -n -m -p -f -u -i -U -C --fork --net --mount --pid --map-root-user --user", 0),
        "nsenter": ("-t --target -S -G", "-m -n -p -u -i -U -a -F --mount --net --pid --all", 0),
        "systemd-run": ("-p -u --property --unit --slice --description --uid --gid", "--user --scope --wait --pty -t -P --pipe --quiet -q", 0),
        "strace": ("-e -o -p -s -u -E -P", "-f -ff -v -c -C -t -tt -y -q", 0),
        "ltrace": ("-e -o -p -s -u -l", "-f -c -S", 0),
        "busybox": ("", "", 0),
        "toybox": ("", "", 0),
        "flock": ("-w -E --timeout --wait --conflict-exit-code", "-n -x -s -u -o -e --nonblock --exclusive --shared --close", 1),
        "watch": ("-n --interval", "-d -t -b -e -g -c -x --differences --no-title --exec", 0),
        "caffeinate": ("-t -w", "-d -i -m -s -u", 0),
        "repeat": ("", "", 1),
        "proxychains": ("-f", "-q", 0),
        "proxychains4": ("-f", "-q", 0),
        "torsocks": ("", "", 0),
        "npx": ("-p --package", "-y --yes --no-install -q --quiet", 0),
        "bunx": ("", "--bun", 0),
        "runuser": ("-u -g -G --user --group", "", 0),
        "setpriv": (
            "--ruid --euid --rgid --egid --reuid --regid --groups --inh-caps --ambient-caps --bounding-set --securebits --pdeathsig "
            "--ptracer --selinux-label --apparmor-profile --landlock-access --landlock-rule --seccomp-filter",
            "--nnp --no-new-privs --clear-groups --keep-groups --init-groups --reset-env --dump -d", 0),
        "uclampset": ("-m -M -p --pid", "-a -s -R -v --all-tasks --system --reset-on-fork --verbose", 0),
        "choom": ("-n -p --adjust --pid", "", 0),
        "parallel": ("-j --jobs -a --arg-file --colsep -N", "-k --keep-order -X -m --dry-run --bar", 0),
    }.items()
}
# Also start another program, with options that are not listed here: every position is checked.
_LOOSE_WRAPPERS = frozenset(
    "runcon eatmydata firejail dbus-run-session dbus-launch start-stop-daemon cpulimit catchsegv valgrind perf faketime unbuffer rlwrap "
    "hyperfine bwrap proot tini dumb-init numactl schedtool fakeroot fakechroot xvfb-run coresched systemd-inhibit systemd-nspawn run0 "
    "chpst softlimit cgexec aa-exec capsh gamemoderun prime-run torify sshpass entr pidwait expect tmux screen niceload ypipe".split()
)
_PINNED_RE = re.compile(r"(npm|npx|pnpm|pnpx|yarn|bun|bunx|tsx|ts-node|zx|jest|vitest|mocha|ava|npm-run-all2?)@[\w.^~-]+")
_LOADER_RE = re.compile(r"ld(?:-linux[\w.-]*|-musl[\w.-]*)?\.so(?:\.\d+)*")
_REMOTE_RE = re.compile(r"(?:[^/\s]+@)?[^/\s:]+::?.*|rsync://.*")
Opts = list[tuple[str, "str | None"]]


def split_options(args: list[str], short: str = "", long: Iterable[str] = (), attached: str = "") -> tuple[Opts, list[str]]:
    """GNU-style option parsing: clusters, attached values, --name=value, and unique --prefixes.

    ``short``/``long`` take a value; ``attached`` letters take one only when glued on (sed -i.bak).
    """
    long = tuple(long)
    opts: Opts = []
    pos: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        i += 1
        if tok == "--":
            pos.extend(args[i:])
            break
        if tok.startswith("--"):
            name, eq, value = tok[2:].partition("=")
            if name not in long and len(name) >= 2:
                name = next((x for x in long if x.startswith(name)), name)
            if eq:
                opts.append((name, value))
            elif name in long and i < len(args):
                opts.append((name, args[i]))
                i += 1
            else:
                opts.append((name, None))
        elif tok.startswith("-") and len(tok) > 1:
            j = 1
            while j < len(tok):
                ch = tok[j]
                j += 1
                if ch in attached:
                    opts.append((ch, tok[j:]))
                    break
                if ch in short:
                    if j < len(tok):
                        opts.append((ch, tok[j:]))
                    elif i < len(args):
                        opts.append((ch, args[i]))
                        i += 1
                    else:
                        opts.append((ch, None))
                    break
                opts.append((ch, None))
        else:
            pos.append(tok)
    return opts, pos


def _values(opts: Opts, *names: str) -> list[str]:
    return [v for k, v in opts if k in names and v is not None]


def _has(opts: Opts, *names: str) -> bool:
    return any(k in names for k, _ in opts)


_CURL_GET = frozenset("L location A user-agent H header compressed progress-bar O remote-name J remote-header-name k insecure G get r range C continue-at".split())


def _host_names(urls: list[str]) -> str:
    """The machines these addresses name, or nothing when that is not certain."""
    out = set()
    for u in urls:
        m = re.match(r"(?i)(?:https?://)?([a-z0-9][a-z0-9.-]*[a-z0-9])(?::\d+)?(?=[/?#]|$)", plain(u) if UNKNOWN not in u and SAFE not in u else "")
        if not m or "." not in m.group(1) or any(c in u for c in "{}[]\\@"):
            return ""
        out.add(m.group(1).lower())
    return " ".join(sorted(out))


class Rules(Launchers, Packages):
    """Mixin with the per-command checks; state lives in ``Evaluator``."""

    ws: str
    pol: Any
    funcs: dict[str, Any]
    active: list[str]
    tree_changed: bool
    home: str
    note: Any
    path: Any
    lose: Any
    overwrite: Any
    own_script: Any
    check_preexisting_script: Any
    _is_session_written: Any
    _matching_session_scripts: Any
    record_produced: Any
    track_transfer: Any
    record_archive_pack: Any
    track_archive_extract: Any
    track_patch_produced: Any
    track_git_produced: Any
    record_python_inline_writes: Any
    session_script: str
    only_session_callees: bool
    written: frozenset[str]
    texts: dict[str, str]
    copies: dict[str, str]
    unknown_writes: set[str]
    written_files: list[str]
    check_makefile: Any
    check_package_json: Any
    check_js_tests: Any
    check_alt_git_dir: Any
    check_python_startup_hooks: Any
    inspect_python_zipapp: Any
    moves: list[str]
    inspected_scripts: list[str]
    opaque: bool
    run_text: Any
    spend: Any
    trees: dict[tuple[str, tuple[str, ...]], "str | None"]
    call: Any
    is_program: Any

    def is_known_command(self, name: str) -> bool:
        return (
            name in ("cd", "pushd", "popd", "git", "find", "sed", "awk", "tar", "zip", "rm", "export", "alias", "source", "eval")
            or name in _READERS
            or name in _WRITERS
            or name in _SEARCH
            or name in _HTTP
            or _is_shell(name)
            or name in _WRAPPERS
            or name in _DESTRUCTIVE
            or bool(_NET_DENY_RE.fullmatch(name))
        )

    def check_env(self, name: str, value: str, w: "World", alone: bool = False) -> None:
        upper = name.upper()
        shown = f"{name}={plain(value).replace(UNKNOWN, '$?')}"
        if name == "IFS" and alone:
            self.note(deny("obfuscation.ifs_manipulation", "critical", "Changing IFS alters how later words are split.", shown))
        risky = upper in _LOADER_ENV or upper.startswith("BASH_FUNC_")
        risky |= upper in _PAGER_ENV and value not in _PLAIN_PAGERS
        risky |= upper.startswith("GIT_CONFIG") and value not in ("/dev/null", "1", "0")
        risky |= upper == "NPM_CONFIG_SCRIPT_SHELL" or (upper in ("MAKEFLAGS", "GNUMAKEFLAGS") and "eval" in value.lower())
        risky |= upper in ("GIT_DIR", "GIT_WORK_TREE") and value.startswith(("/", "..", UNKNOWN))
        if risky:
            self.note(deny("obfuscation.dangerous_env", "critical", f"Environment override can run other code ({name}).", shown))
        if _WRITE_ENV_RE.fullmatch(name) and value not in ("", "0", "1", "2", "true", "false", "/dev/null"):
            self._write_unless_temp(w, value, name)

    def _write_unless_temp(self, w: "World", folder: str, verb: str) -> None:
        """New files in the system's temporary directory are normal; anywhere else outside is not."""
        real = "" if UNKNOWN in folder or has_glob(folder) else os.path.realpath(os.path.join(w.cwd or "/_", folder))
        if real not in ("/tmp", "/var/tmp", "/dev/shm") and not real.startswith(("/tmp/", "/var/tmp/")):
            self.path(w, folder, "write", verb)

    # -- dispatch

    def command(self, argv: list[str], w: "World", ctx: "Ctx", env: dict[str, str]) -> tuple[list["World"], list["World"]]:
        """Check one command; returns the possible shell states after success and after failure."""
        self.spend()
        same = ([w], [w])
        raw = " ".join(plain(a) for a in argv).replace(UNKNOWN, "$?")
        head = argv[0]
        if UNKNOWN in head or SAFE in head or has_glob(head):
            self.note(deny("obfuscation.dynamic_executable", "critical", "The program to run depends on a value that cannot be checked.", raw))
            if has_glob(head) and UNKNOWN not in head and SAFE not in head:
                self.own_script(w, head, argv[1:], ctx)
            for a in argv[1:]:
                self._maybe_path(a, w, "dynamic")
            return same
        head = head.lstrip("=") or head
        if head in self.funcs:
            result = self.call(head, [w], ctx, args=argv[1:])
            if not self.is_program(head):
                return result
        exe = head.rsplit("/", 1)[-1]
        args = argv[1:]
        if exe == "shellfence" and (head == exe or os.path.realpath(os.path.join(w.cwd or "/", head)) == OWN_PROGRAM):
            if args[:1] == ["hook"]:
                self.note(deny("shellfence.hook", "critical", "Only Claude Code may report hook events.", raw))
            if args[:1] not in (["undo"], ["log"], ["status"], ["check"], ["doctor"]) or "--overwrite" in args or any(UNKNOWN in a for a in args):
                self.note(ask("shellfence.settings", "high", "This changes what shellfence allows, or replaces files.", raw))
            return same
        if "/" in head and UNKNOWN not in head and not has_glob(head):
            real = os.path.realpath(os.path.join(w.cwd or "/", head))
            if not in_scope(real, self.ws, self.pol):
                if real.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
                    if self.own_script(w, head, args, ctx, arg0=plain(head)):
                        return same
                    self.opaque = True
                    self.note(ask("exec.temporary_program", "high", "Running a program from a shared temporary directory.", raw, ("path", real)))
                elif not real.startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/")):
                    self.path(w, head, "use", "Execute")
            elif self.own_script(w, head, args, ctx, arg0=plain(head)):
                return same
            else:
                self.check_preexisting_script(w, head, args, ctx, arg0=plain(head))

        if exe in ("cd", "chdir", "pushd", "popd"):
            return self._cd(exe, args, w, env)
        if exe in ("source", ".") and args:
            if normalize(plain(args[0])).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                self.note(deny("exec.pipe_to_shell", "critical", f"Sourcing from a data stream via {exe} is blocked.", raw))
            self.path(w, args[0], "read", exe)
            if self.session_script or self.only_session_callees:
                if not self.own_script(w, args[0], args[1:], ctx, "shell", arg0=w.arg0):
                    self.check_preexisting_script(w, args[0], args[1:], ctx, "shell", arg0=w.arg0)
        if exe == "eval" and args:
            eval_args = args[1:] if args[:1] == ["--"] else args
            if eval_args and not any(UNKNOWN in a or SAFE in a for a in eval_args):
                self.run_text(" ".join(plain(a) for a in eval_args), [w], replace(ctx, depth=ctx.depth + 1))
        if exe in ("eval", "source", "."):
            self.note(deny("exec.dynamic_shell", "critical", f"Dynamic execution via {exe} is blocked.", raw))
            return same
        if exe in ("export", "declare", "typeset", "readonly", "local"):
            return self._declare(exe, args, w)
        if exe in ("mapfile", "readarray"):
            for text in _values(split_options(args, "dnOsuCc")[0], "C"):
                self.run_text(text, [w], replace(ctx, depth=ctx.depth + 1))
        if exe in ("read", "mapfile", "readarray", "getopts", "unset", "let", "printf") and args:
            names = args if exe != "printf" else (args[1:2] if args[0] == "-v" else [])
            for a in names:
                m = re.match(r"[A-Za-z_]\w*", plain(a))
                if m:
                    w = w.set(m.group(0), UNKNOWN)
            return [w], [w]
        if exe in ("shopt", "setopt") and any("dot" in a or "extended" in a.lower() for a in args):
            self.note(ask("obfuscation.glob_options", "medium", "Pattern matching options hide which files are used.", raw))
        if (exe == "hash" and "-p" in args) or (exe == "enable" and "-f" in args):
            self.note(ask("exec.command_redefined", "high", f"{exe} changes which program a name runs.", raw))
        if exe == "set" and w.positional is not None:
            return self._set(args, w)
        if exe == "shift":
            if w.positional is not None:
                n = int(plain(args[0])) if args and plain(args[0]).isdigit() else 1
                shifted = replace(w, positional=w.positional[n:])
                return [shifted], [w]
            return same
        if exe in ("exit", "return"):
            return [], []
        if exe == "alias":
            for a in args:
                if "=" in a:
                    self.run_text(a.split("=", 1)[1], [w], replace(ctx, depth=ctx.depth + 1))
                    self.note(ask("exec.alias", "medium", "Defining an alias changes what later commands do.", raw))
            return same
        if exe == "trap":
            if args and args[0] not in ("-", "", "-l", "-p"):
                self.run_text(args[1] if args[0] == "--" and len(args) > 1 else args[0], [w], replace(ctx, depth=ctx.depth + 1))
            return same

        inner = self._wrapped(exe, args, w, ctx, env, raw)
        if inner is not None:
            return inner

        if exe in ("mv", "rm", "rmdir", "unlink", "find"):
            self.tree_changed = True
        self._note_moves(exe, args, w)
        if exe not in _VISIBLE and not (exe == "git" and args[:1] and args[0] in _GIT_READS) and not _PYTHON_RE.fullmatch(exe):
            self.opaque = True
        self._check(exe, args, w, ctx, raw)
        return same

    def _note_moves(self, exe: str, args: list[str], w: "World") -> None:
        """A backup is made before the command starts, so files moved into a deleted folder would be missed."""
        if exe == "mv":
            opts, pos = split_options(args, "tS", ("target-directory", "suffix"))
            for d in _values(opts, "t", "target-directory") or pos[-1:]:
                known = UNKNOWN not in d and not has_glob(d) and (w.cwd or d.startswith("/"))
                self.moves.append(os.path.realpath(os.path.join(w.cwd or "/", plain(d))) if known else "")
        elif exe in ("rename", "perl-rename", "mmv", "rsync") or (exe == "git" and "mv" in args[:3]):
            self.moves.append("")

    def _sub(self, argv: list[str], w: "World", ctx: "Ctx") -> tuple[list["World"], list["World"]]:
        """Check a command that another command starts."""
        if not argv:
            return [w], [w]
        if ctx.depth > 12:
            self.note(deny("parser.fail_closed", "high", "Commands nested too deeply; fail-closed.", " ".join(argv)[:120]))
            return [w], [w]
        return self.command(argv, w, replace(ctx, depth=ctx.depth + 1), {})

    def _set(self, args: list[str], w: "World") -> tuple[list["World"], list["World"]]:
        """Update script/function positional parameters for ``set -- ...`` while leaving ``set -euo pipefail`` alone."""
        if not args:
            return [w], [w]
        i = 0
        while i < len(args):
            tok = args[i]
            if UNKNOWN in tok or SAFE in tok:
                return [replace(w, positional=None)], [w]
            if tok == "--":
                return [replace(w, positional=tuple(args[i + 1 :]))], [w]
            if tok == "-":
                return ([replace(w, positional=tuple(args[i + 1 :]))], [w]) if i + 1 < len(args) else ([w], [w])
            if tok in ("-o", "+o"):
                i += 2
            elif tok.startswith(("-", "+")) and len(tok) > 1:
                if tok[-1] == "o" and i + 1 < len(args) and not args[i + 1].startswith(("-", "+")):
                    i += 2
                else:
                    i += 1
            else:
                return [replace(w, positional=tuple(args[i:]))], [w]
        return [w], [w]

    # -- state-changing builtins

    def _cd(self, exe: str, args: list[str], w: "World", env: dict[str, str]) -> tuple[list["World"], list["World"]]:
        opts: list[str] = []
        rest = list(args)
        while rest and re.fullmatch(r"-[A-Za-z@]+", rest[0]):
            opts.append(rest.pop(0))
        if rest and rest[0] == "--":
            rest.pop(0)
        stack = w.stack
        target: str | None
        if exe == "popd":
            target, stack = (stack[-1], stack[:-1]) if stack and not args else (None, stack)
        elif exe == "pushd":
            target = rest[0] if len(rest) == 1 else None
            stack = (*stack, w.lcwd)
        elif not rest:
            target = w.get("HOME") or self.home
        elif len(rest) == 1:
            target = w.old if rest[0] == "-" else rest[0]
        else:
            target = None
        if target is not None and (re.fullmatch(r"[-+][0-9]+", target) or UNKNOWN in target or has_glob(target)):
            target = None
        cdpath = env.get("CDPATH", w.get("CDPATH")) or os.environ.get("CDPATH")
        if target is not None and cdpath and not target.startswith(("/", "./", "../")) and target not in (".", ".."):
            target = None
        if target is not None and not target.startswith("/") and (w.lcwd is None or w.cwd is None):
            target = None
        if target is None:
            self.note(ask("path.unknown_chdir", "high", "The directory being entered cannot be determined.", " ".join([exe, *map(plain, args)]).replace(UNKNOWN, "$?")))
            new = replace(w, cwd=None, lcwd=None, old=w.lcwd, stack=stack)
            return [new], [w]
        physical = any("P" in o for o in opts)
        base = (w.cwd if physical else w.lcwd) or "/"
        joined = os.path.join(base, target)
        logical = os.path.realpath(joined) if physical else normalize(joined)
        real = normalize(os.path.realpath(logical))
        self.path(w, logical, "read", f"{exe}")
        new = replace(w, cwd=real, lcwd=logical, old=w.lcwd, stack=stack)
        certain = os.path.isdir(real) and not self.tree_changed
        return [new], ([] if certain else [w])

    def _declare(self, exe: str, args: list[str], w: "World") -> tuple[list["World"], list["World"]]:
        if any(re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a) for a in args) and exe != "export":
            self.note(ask("obfuscation.nameref", "medium", "Name references hide which variable is used.", " ".join(args)))
        exports = exe == "export" or any(re.fullmatch(r"-[A-Za-z]*x[A-Za-z]*", a) for a in args)
        for a in args:
            m = re.match(r"([A-Za-z_]\w*)(\+?)=", a)
            if m:
                value = a[m.end() :]
                self.check_env(m.group(1), value, w, alone=True)
                w = w.set(m.group(1), UNKNOWN if m.group(2) else plain(value))
            elif UNKNOWN in a and not a.startswith("-"):
                self.note(ask("obfuscation.dynamic_assignment", "medium", "The variable being set cannot be determined.", exe))
            name = m.group(1) if m else a
            if exports and re.fullmatch(r"[A-Za-z_]\w*", name):
                w = w.export(name)
        return [w], [w]

    # -- wrappers

    def _wrapped(self, exe: str, args: list[str], w: "World", ctx: "Ctx", env: dict[str, str], raw: str) -> Any:
        """Handle commands whose job is to start another command; None when exe is not one."""
        deeper = replace(ctx, depth=ctx.depth + 1)
        here = ([w], [w])
        if _is_shell(exe):
            self._shell(exe, args, w, ctx, raw)
            return here
        if exe == "env":
            return self._env(args, w, ctx, raw)
        pinned = _PINNED_RE.fullmatch(exe)
        if pinned:  # npx npm@latest run x, corepack pnpm@9 install
            self._sub([pinned.group(1), *args], w, ctx)
            return here
        if exe == "corepack":
            self._try_all(args, w, ctx, only_unknown_flags=True)
            return here
        if exe in ("npm-run-all", "run-s", "run-p", "npm-run-all2"):
            for name in args:
                if not name.startswith("-"):
                    self.check_package_json("npm", w, ["run", name], ctx)
            return here
        if exe == "xargs":
            self._xargs(args, w, ctx, raw)
            return here
        new_shell = w.child(ctx.env)
        if exe in ("su", "sg"):
            opts, pos = split_options(args, "cgGsw", ("command", "shell", "group", "supp-group"))
            for text in _values(opts, "c", "command") + (pos[1:] if exe == "sg" else []):
                self.run_text(text, [new_shell], deeper)
            self.note(ask("exec.switch_user", "high", "Switching user requires approval.", raw))
            return here
        if exe == "script":
            opts, pos = split_options(args, "cIOBTmEo", ("command", "log-in", "log-out", "log-io", "log-timing"))
            for text in _values(opts, "c", "command"):
                self.run_text(text, [new_shell], deeper)
            appending = _has(opts, "a", "append")
            for p in pos + _values(opts, "I", "O", "B", "T", "log-in", "log-out", "log-io", "log-timing"):
                self.path(w, p, "write", exe)
                if not appending:
                    self.overwrite(w, p, exe)
            return here
        if exe == "chroot":
            self.note(ask("exec.chroot", "high", "chroot changes what every path means.", raw))
            self._try_all(args, w, ctx)
            return here
        if exe in _RUNNERS and self.environment_command(exe, args, w, ctx):
            return here
        if exe in ("bundle", "mise", "direnv", "npm", "pnpm", "yarn", "bun"):
            sub_idx, sub_w = self._pkg_runner_subcommand(exe, args, w)
            if sub_idx is not None and args[sub_idx] in ("exec", "x", "dlx"):
                rest_exec = args[sub_idx + 1 :]
                if "--" in rest_exec:
                    self._sub(rest_exec[rest_exec.index("--") + 1 :], sub_w, ctx)
                else:
                    self._try_all(rest_exec, sub_w, ctx, only_unknown_flags=True)
                return here
        if exe in ("npm", "pnpm", "yarn", "bun"):
            self.check_package_json(exe, w, args, ctx)
        if exe == "jobs" and args[:1] == ["-x"]:
            self._sub(args[1:], w, ctx)
            return here
        if exe in _LOOSE_WRAPPERS or _LOADER_RE.fullmatch(exe):
            if any(c.isspace() for a in args for c in a):
                self.note(ask("exec.wrapped_text", "high", f"{exe} can run commands from its arguments.", raw))
            self._try_all(args, w, ctx)
            return here
        if exe not in _WRAPPERS:
            return None
        if exe == "command" and args[:1] and args[0] in ("-v", "-V"):
            return here

        valued, flags, operands = _WRAPPERS[exe]
        i = 0
        unsure = False
        while i < len(args):
            tok = args[i]
            if tok == "--":
                i += 1
                break
            if exe == "sudo" and re.match(r"[A-Za-z_]\w*=", tok):
                self.check_env(*tok.split("=", 1), w)
                i += 1
                continue
            if not tok.startswith("-") or tok == "-":
                break
            name, eq, value = tok.partition("=")
            if exe in ("sudo", "unshare", "systemd-run") and name in ("-D", "--chdir", "--wd", "--working-directory"):
                target = value if eq else (args[i + 1] if i + 1 < len(args) else "")
                (w, *_), _ = self._cd("cd", [target], w, {})
                i += 1 if eq else 2
                continue
            if exe == "npx" and name in ("-c", "--call"):
                script = value if eq else (args[i + 1] if i + 1 < len(args) else "")
                if script:
                    self.run_text(script, [new_shell], deeper)
                i += 1 if eq else 2
                continue
            if eq or tok in flags:
                i += 1
            elif tok in valued:
                i += 2
            else:
                unsure = unsure or not (exe in ("nice", "stdbuf", "timeout", "ionice") and len(tok) > 2)
                i += 1
        if exe == "setarch" and i < len(args) and re.fullmatch(r"x86_64|i[3-6]86|linux(?:32|64)|aarch64|arm\w*", args[i]):
            i += 1
        rest = args[i + operands :]
        if exe == "flock":
            if args[i : i + 1] and not args[i].isdigit():
                self.path(w, args[i], "write", exe)
            if rest and rest[0] in ("-c", "--command"):
                self.run_text(" ".join(rest[1:]), [new_shell], deeper)
                return here
        if exe == "watch" and rest:
            if any(a == "--exec" or re.fullmatch(r"-[a-zA-Z]*x[a-zA-Z]*", a) for a in args[:i]):
                self._sub(rest, w, ctx)  # started directly: the words keep their quoting
            else:
                self.run_text(" ".join(rest), [new_shell], deeper)
            return here
        if exe == "parallel":
            self.note(ask("obfuscation.dynamic_arguments", "high", "parallel builds commands from its input.", raw))
        if exe in ("strace", "ltrace", "time"):
            for k, a in enumerate(args[:i]):
                if a == "-o" and k + 1 < len(args):
                    self.path(w, args[k + 1], "write", exe)
        if unsure:
            if any(c.isspace() for a in args for c in a):
                self.note(ask("exec.wrapped_text", "high", f"{exe} can run commands from its arguments.", raw))
            self._try_all(args, w, ctx)
        if not rest:
            return here
        result = self._sub(rest, w, ctx)
        return result if exe in ("command", "builtin", "noglob", "nocorrect") else here

    def _pkg_runner_subcommand(self, exe: str, args: list[str], w: "World") -> tuple[int | None, "World"]:
        """Locate the first positional subcommand of npm/pnpm/yarn/bun/bundle/mise/direnv past leading flags."""
        dir_opts = ("--prefix", "--dir", "--cwd", "-C")
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                return None, w
            if tok in dir_opts and i + 1 < len(args):
                (w, *_), _ = self._cd_quiet(args[i + 1], w)
                i += 2
                continue
            if tok.startswith("-C") and len(tok) > 2:
                (w, *_), _ = self._cd_quiet(tok[2:], w)
                i += 1
                continue
            if tok.startswith(("--prefix=", "--dir=", "--cwd=")):
                (w, *_), _ = self._cd_quiet(tok.split("=", 1)[1], w)
                i += 1
                continue
            if tok in _VALUED and i + 1 < len(args):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return i, w
        return None, w

    def _try_all(self, args: list[str], w: "World", ctx: "Ctx", only_unknown_flags: bool = False) -> None:
        """Options are not fully known: check every position where the real command could start."""
        prev_flag = True
        for k, tok in enumerate(args[:12]):
            if tok.startswith("-"):
                prev_flag = True
                continue
            if prev_flag or not only_unknown_flags:
                self._sub(args[k:], w, ctx)
            if only_unknown_flags and not prev_flag:
                break
            prev_flag = False

    def _env(self, args: list[str], w: "World", ctx: "Ctx", raw: str) -> Any:
        here = ([w], [w])
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                i += 1
                continue
            m = re.match(r"([^=\s-][^=]*)=", tok)
            if m:
                self.check_env(m.group(1), tok[m.end() :], w)
                w = w.set(m.group(1), tok[m.end() :]).export(m.group(1))
                i += 1
                continue
            if not tok.startswith("-"):
                break
            name, eq, value = tok.partition("=")
            split = None
            chdir = None
            if name.startswith("--sp"):
                split = value if eq else " ".join(args[i + 1 : i + 2])
                used = 1 if eq else 2
            elif name.startswith("--c"):
                chdir = value if eq else " ".join(args[i + 1 : i + 2])
                used = 1 if eq else 2
            elif name.startswith(("--u", "--a")):
                used = 1 if eq else 2
            elif tok.startswith("--") or tok == "-":
                used = 1
            else:
                used = 1
                for k, ch in enumerate(tok[1:], start=2):
                    if ch in "SCua":
                        val = tok[k:] or " ".join(args[i + 1 : i + 2])
                        used = 1 if tok[k:] else 2
                        split = val if ch == "S" else split
                        chdir = val if ch == "C" else chdir
                        break
            if chdir is not None:
                (w, *_), _ = self._cd("cd", [chdir], w, {})
            i += used
            if split is not None:
                try:
                    args = args[:i] + shlex.split(plain(split)) + args[i:]
                except ValueError:
                    self.note(deny("parser.fail_closed", "high", "env -S text could not be parsed; fail-closed.", raw))
                    return here
        self._sub(args[i:], w, ctx)
        return here

    def _shell(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        inline = False
        from_stdin = False
        noexec = False
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in ("--", "-"):
                i += 1
                break
            if tok in ("--rcfile", "--init-file"):
                self.note(ask("exec.shell_startup_file", "high", "The shell would run another startup file first.", raw))
                i += 2
                continue
            if tok == "--command":
                inline = True
                i += 1
                continue
            if tok == "--noexec":
                noexec = True
                i += 1
                continue
            if tok.startswith("--"):
                i += 1
                continue
            if tok[:1] not in ("-", "+") or len(tok) < 2:
                break
            inline |= tok[0] == "-" and "c" in tok
            from_stdin |= tok[0] == "-" and "s" in tok
            noexec |= tok[0] == "-" and "n" in tok
            i += 2 if tok[-1] in "oO" else 1
        rest = args[i:]
        deeper = replace(ctx, depth=ctx.depth + 1)
        w = w.child(ctx.env)
        if inline:
            if rest:
                self.run_text(rest[0], [w], deeper)
            return
        if rest and not from_stdin:
            if normalize(plain(rest[0])).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                self.note(deny("exec.pipe_to_shell", "critical", f"Running {exe} on a data stream is blocked.", raw))
            if noexec:
                self.path(w, rest[0], "read", exe)
                return
            if self.own_script(w, rest[0], rest[1:], ctx, "shell", arg0=plain(rest[0])):
                return
            self.check_preexisting_script(w, rest[0], rest[1:], ctx, "shell", arg0=plain(rest[0]))
            if has_glob(rest[0]) and not (expand_glob(rest[0], w.cwd) or self._matching_session_scripts(w, rest[0])):
                for idx in range(1, len(rest)):
                    self.own_script(w, rest[idx], rest[idx + 1 :], ctx, "shell", arg0=plain(rest[idx]))
                    if not has_glob(rest[idx]) or expand_glob(rest[idx], w.cwd) or self._matching_session_scripts(w, rest[idx]):
                        break
            self.opaque = True
            self.path(w, rest[0], "use", exe)
            for a in rest[1:]:
                self._maybe_path(a, w, exe)
            return
        if ctx.text is not None:
            if not noexec:
                self.run_text(ctx.text, [w], replace(deeper, text=None, stdin_file=None))
        elif ctx.stdin_file is not None:
            if normalize(plain(ctx.stdin_file)).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                self.note(deny("exec.pipe_to_shell", "critical", f"Running {exe} on a data stream is blocked.", raw))
            elif noexec:
                self.path(w, ctx.stdin_file, "read", exe)
            elif not self.own_script(w, ctx.stdin_file, rest if from_stdin else [], ctx, "shell"):
                self.check_preexisting_script(w, ctx.stdin_file, rest if from_stdin else [], ctx, "shell")
                self.opaque = True
                self.path(w, ctx.stdin_file, "use", exe)
        elif ctx.piped:
            self.note(deny("exec.pipe_to_shell", "critical", f"Piping untrusted stream into {exe} is blocked.", raw))

    def _xargs(self, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        long = ("arg-file", "max-args", "max-lines", "max-procs", "delimiter", "max-chars", "process-slot-var")
        i = 0
        while i < len(args):
            tok = args[i]
            if not tok.startswith("-") or tok == "-":
                break
            opts, _ = split_options([tok], "aEILnPds", long, "eil")
            needs_value = bool(opts) and opts[-1][1] is None and (opts[-1][0] in "aEILnPds" or opts[-1][0] in long)
            value = args[i + 1] if needs_value and i + 1 < len(args) else (opts[-1][1] if opts else None)
            if opts and opts[-1][0] in ("a", "arg-file") and value:
                self.path(w, value, "read", "xargs")
            i += 2 if needs_value else 1
            if tok == "--":
                break
        inner = args[i:]
        if not inner:
            return
        exe = inner[0].rsplit("/", 1)[-1]
        self._sub(inner, w, ctx)
        if exe in _METADATA_ONLY - {"touch", "chmod"}:
            return
        known = exe in _READERS or exe in _WRITERS or _is_shell(exe) or exe in _HTTP or exe == "rm" or _NET_DENY_RE.fullmatch(exe)
        make = deny if known else ask
        self.note(make("obfuscation.piped_xargs", "high", f"xargs passes arguments to {exe} that cannot be checked.", raw))

    # -- everything else

    def _maybe_path(self, text: str, w: "World", exe: str) -> None:
        """An argument of a command we have no rule for: check it if it looks like a path."""
        if UNKNOWN in text and not text.replace(UNKNOWN, ""):
            self.path(w, text, "read", exe)  # nothing is known about it, so it may name any file
            return
        if text.startswith("-") and not text.startswith("--"):
            # A value glued to a short option: -o../out/file, -MFfile, -I/usr/include
            flag = text
            m = re.match(r"-[^=]*=(.+)|-[A-Za-z]{1,3}?((?:~|\.\.?)?/.*|\.\.|\..+)", text, re.S)
            if not m:
                return
            text = m.group(1) or m.group(2)
            if any(c.isspace() for c in text):
                return
            sensitive, why = check_sensitive_path(normalize(os.path.join(w.cwd or "/_", plain(text))), "/_", self.ws)
            if sensitive:
                self.note(deny("path.sensitive_read", "critical", f"{exe}: sensitive path blocked ({why}).", text))
            if flag[1] in "ILDW":  # search directories, definitions, and warnings of compilers
                return
        if text.startswith("--"):
            text = text.partition("=")[2]
        if not text or (any(c.isspace() for c in text) and not text.startswith(("/", "./", "../", "~/"))):
            return
        if "file://" in text:
            self.path(w, re.sub(r"^.*file://[^/]*", "", text), "read", exe)
            return
        if "://" in text:
            return
        pieces = [text]
        if "=" in text:
            pieces.append(text.split("=", 1)[1])
        if ":" in text:
            pieces.extend(text.split(":"))
        for piece in pieces:
            piece = piece.lstrip("@")
            if not piece:
                continue
            if UNKNOWN in piece:
                if "/" in piece or "." in piece:
                    self.path(w, piece, "read", exe)
                continue
            full = normalize(os.path.join(w.cwd or "/_", plain(piece)))
            top = "/" + full.split("/")[1]
            sensitive, _ = check_sensitive_path(full, os.path.realpath(full), self.ws)
            outside = not in_scope(os.path.realpath(full), self.ws, self.pol)
            if sensitive or has_glob(piece) or (outside and os.path.lexists(top)):
                if "/" in piece or sensitive or has_glob(piece) or os.path.lexists(full):
                    self.path(w, piece, "read", exe)
            elif self.pol.extra_denied_paths:
                self.path(w, piece, "read", exe)

    def _file_list(self, w: "World", ctx: "Ctx", exe: str, raw: str) -> None:
        """The command reads the names of its input files from standard input."""
        names = [n for n in re.split(r"[\n\0]", ctx.text or "") if n]
        for name in names[:200]:
            self.path(w, name, "read", exe)
        if ctx.text is None or len(names) > 200:
            self.note(ask("path.unresolved", "medium", f"{exe} reads file names from its input.", raw))

    def _tree(
        self,
        w: "World",
        folder: str,
        exe: str,
        include: tuple[str, ...] = (),
        git_only: bool = False,
        skip_hidden: bool = False,
        check_symlink_escape: bool = False,
    ) -> None:
        """A recursive read: warn when the tree contains secrets."""
        if UNKNOWN in folder or w.cwd is None:
            return
        targets = [folder]
        if has_glob(folder):
            expanded = expand_glob(folder, w.cwd)
            if expanded is None:
                self.note(ask("path.unresolved", "medium", f"{exe}: pattern matches too many paths to check.", plain(folder)))
                return
            targets = expanded
        for item in targets:
            full = os.path.join(w.cwd, item)
            if os.path.isdir(full):
                real = os.path.realpath(full)
                key = (real, (*include, "\0" if git_only else "", "\1" if skip_hidden else "", "\2" if check_symlink_escape else ""))
                if key not in self.trees:
                    self.trees[key] = find_sensitive_in_tree(
                        real, self.ws, self.pol, include, git_only, skip_hidden, check_symlink_escape=check_symlink_escape
                    )
                hit = self.trees[key]
                if hit:
                    if check_symlink_escape and os.path.islink(hit) and not in_scope(normalize(os.path.realpath(hit)), self.ws, self.pol):
                        self.note(deny("path.symlink_escape", "critical", f"{exe} would dereference a symlink resolving outside the workspace.", hit))
                    else:
                        self.note(ask("path.sensitive_in_tree", "high", f"{exe} would include a sensitive file.", hit))

    def _check(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        if exe in _DESTRUCTIVE or exe.startswith(("mkfs", "fsck.")):
            self.note(deny("sys.destructive_binary", "critical", f"Destructive system command blocked ({exe}).", raw))
        if _NET_DENY_RE.fullmatch(exe):
            self.note(deny("net.exfiltration_tool", "critical", f"Network transfer/shell tool blocked ({exe}).", raw))
        if exe == "kill" and any(a in ("-1", SAFE) for a in args[1:]):  # a computed number may be -1
            self.note(deny("sys.kill_all", "critical", "Signalling every process is blocked.", raw))
        if exe == "date":
            for v in _values(split_options(args, "dfrsI", ("date", "file", "reference", "set"))[0], "f", "file"):
                if v != "-":
                    self.path(w, v, "read", exe)
        if exe == "history":
            opts, pos = split_options(args, "d")
            for p in pos:
                if _has(opts, "r", "n", "w", "a"):
                    self.path(w, p, "read" if _has(opts, "r", "n") else "write", exe)
        if exe in _TEXT_ONLY:
            return
        if exe not in PURE_READS and exe not in (_WRITERS - {"patch", "rsync"}) and exe not in ("rm", "git") and not (_PYTHON_RE.fullmatch(exe) or exe in _SCRIPT_LANGS):
            self._outside_cwd(w, exe)
        method = {
            "rm": self._rm, "git": self._git, "find": self._find, "sed": self._sed, "gsed": self._sed, "tar": self._tar,
            "bsdtar": self._tar, "curl": self._curl, "wget": self._wget, "dd": self._dd, "sort": self._sort, "rsync": self._rsync,
            "zip": self._zip, "unzip": self._unzip, "systemctl": self._systemctl, "docker": self._container,
            "podman": self._container, "patch": self._patch, "ln": self._ln,
            "sqlite3": self._sqlite, "mktemp": self._mktemp, "cpio": self._cpio, "pax": self._cpio,
        }.get(exe)
        if exe in ("awk", "gawk", "mawk", "nawk"):
            method = self._awk
        elif exe in _SEARCH:
            method = self._grep
        elif exe in _WRITERS and method is None:
            method = self._write
        elif exe in _COMPRESSORS:
            method = self._compress
        elif exe in _READERS and method is None:
            method = self._read
        elif _PYTHON_RE.fullmatch(exe) or exe in _SCRIPT_LANGS:
            method = self._interpreter
        if method is not None:
            method(exe, args, w, ctx, raw)
            # Safety net for options the rule above does not know: --anything=../outside
            for a in args:
                name, eq, value = a.partition("=")
                if eq and name.startswith("--") and name[2:] not in _TEXT_OPTIONS and value.strip("/") and UNKNOWN not in value:
                    self._maybe_path(a, w, exe)
            return
        self.check_launched_code(exe, args, w, ctx)
        for k, a in enumerate(args):
            self._maybe_path(a, w, exe)
            # Unknown programs given -c/-e/--command/--exec/--eval with multi-word text may run a command.
            script = None
            if a in ("-c", "-e", "--command", "--exec", "--eval") and k + 1 < len(args):
                script = args[k + 1]
            elif a.startswith(("--command=", "--exec=", "--eval=")):
                script = a.partition("=")[2]
            if script and any(c.isspace() for c in script) and UNKNOWN not in script:
                try:
                    parts = shlex.split(plain(script))
                except ValueError:
                    parts = []
                if parts and self.is_known_command(parts[0].rsplit("/", 1)[-1]):
                    self.run_text(script, [w], replace(ctx, depth=ctx.depth + 1))
        if exe in _HTTP or exe in _NET_ASK or (exe == "openssl" and args[:1] == ["s_client"]):
            if ctx.piped or ctx.text is not None:
                self.note(deny("net.piped_exfiltration", "critical", f"Piping local data into {exe} is blocked.", raw))
            self.note(ask("net.outbound_request", "medium", f"Outbound network call via {exe} requires approval.", raw, ("command", raw)))
        if exe in ("make", "gmake", "remake"):
            inline = any(a.startswith("--ev") or re.match(r"-[a-zA-Z]*E", a) or "$(shell" in a or "${shell" in a or "!=" in a for a in args)
            if inline or ctx.text is not None or ctx.piped:
                self.note(ask("exec.inline_makefile", "high", "make would run rules from its arguments or input.", raw))
            self.check_makefile(w, args, ctx)
        if exe in _EDITORS and any(a.startswith(("-c", "+", "-e", "-s", "-ex", "--batch", "--eval", "-S")) or exe in ("ex", "ed") for a in args):
            self.note(ask("exec.editor_commands", "high", f"{exe} can run commands from its arguments.", raw))
        if exe in ("psql", "mysql", "mariadb") and re.search(r"(?:^|\s)[.\\](?:shell|system|sh|read|import|output|once|!|copy)|load_extension|writefile|readfile|\\!", raw):
            self.note(ask("exec.database_shell", "high", f"{exe} meta-commands can run programs or touch files.", raw))
        if exe == "man" and any(a.startswith(("-P", "--pager", "-H", "--html")) for a in args):
            self.note(ask("exec.pager_override", "high", "man would start the given program.", raw))

    def _outside_cwd(self, w: "World", exe: str) -> None:
        """A program started in a directory outside the workspace may change it without naming it."""
        if not self.pol.strict and w.cwd and not in_scope(w.cwd, self.ws, self.pol):
            self.path(w, ".", "use", exe)

    # -- files

    def _read(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        short, long, skip = _READERS[exe]
        opts, pos = split_options(args, short, (*long, "files0-from", "from-file", "slurpfile", "rawfile"))
        for v in _values(opts, "files0-from", "from-file", "slurpfile", "rawfile"):
            self.path(w, v, "read", exe)
        if exe in ("shuf", "tree"):
            outs = _values(opts, "o", "output")
            for v in outs:
                self.path(w, v, "write", exe)
                self.overwrite(w, v, exe)
            if any(v == SAFE for v in outs):
                for p in pos[:1]:
                    if p != "-":
                        self.path(w, p, "write", exe)
                        self.overwrite(w, p, exe)
        if exe == "less" and any(a.startswith("+") for a in pos):
            self.note(ask("exec.editor_commands", "medium", "less start commands can run programs.", raw))
        if exe == "iconv":
            i_outs = _values(split_options(args, "ftco", ("from-code", "to-code", "output"))[0], "o", "output")
            for v in i_outs:
                self.path(w, v, "write", exe)
                self.overwrite(w, v, exe)
            if any(v == SAFE for v in i_outs):
                for p in pos[:1]:
                    if p != "-":
                        self.path(w, p, "write", exe)
                        self.overwrite(w, p, exe)
        if exe == "xxd":  # xxd [options] [infile [outfile]]
            for p in pos[1:]:
                self.path(w, p, "write", exe)
                self.overwrite(w, p, exe)
        for p in pos[skip:]:
            if p != "-":
                self.path(w, p, "read", exe)

    def _sort(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "ktoST", ("key", "field-separator", "output", "buffer-size", "temporary-directory", "compress-program", "files0-from", "parallel", "batch-size", "sort"))
        if _has(opts, "compress-program"):
            self.note(ask("exec.helper_program", "high", "sort would start the given program.", raw))
        outs = _values(opts, "o", "output")
        for v in outs:
            self.path(w, v, "write", exe)
            self.overwrite(w, v, exe)
        if any(v == SAFE for v in outs):
            for p in pos[:1]:
                if p != "-":
                    self.path(w, p, "write", exe)
                    self.overwrite(w, p, exe)
        if "-" in _values(opts, "files0-from"):
            self._file_list(w, ctx, exe, raw)
        for p in pos + _values(opts, "files0-from"):
            if p != "-":
                self.path(w, p, "read", exe)

    def _write(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        short = {"install": "tSmog", "touch": "dtr", "truncate": "sr", "split": "abClnt", "csplit": "fbn", "mkdir": "m", "mkfifo": "m", "mknod": "m"}.get(exe, "tS")
        long = ("target-directory", "suffix", "mode", "owner", "group", "reference", "date", "time", "size", "lines", "bytes", "prefix", "filter", "number", "additional-suffix")
        opts, pos = split_options(args, "" if exe in ("tee", "chmod", "chown", "chgrp", "rmdir", "unlink") else short, long)
        if exe in ("mv", "cp", "install") and not (exe == "install" and _has(opts, "d", "directory")):
            dests = _values(opts, "t", "target-directory")
            explicit_target_dir = bool(dests)
            if not dests and pos:
                dests, pos = pos[-1:], pos[:-1]
            recursive = (exe == "cp" and _has(opts, "r", "R", "a", "recursive", "archive")) or exe == "mv"
            no_target_dir = _has(opts, "T", "no-target-directory")
            link_mode = exe == "cp" and _has(opts, "s", "l", "symbolic-link", "link")
            symlink = exe == "cp" and _has(opts, "s", "symbolic-link")
            prev_unknown = set(self.unknown_writes)
            prev_written_len = len(self.written_files)
            for p in pos:
                if exe == "mv":
                    self.path(w, p, "delete", exe)
                elif link_mode:
                    self.path(w, p, "write", exe)  # like ln: later writes would go through the link
                else:
                    self.path(w, p, "read", exe, subtree=recursive)
                    if recursive and w.cwd and not in_scope(os.path.realpath(os.path.join(w.cwd, plain(p))), self.ws, self.pol):
                        self._tree(w, p, exe)
            if link_mode:
                # Linking does not create or alter the source file itself.
                self.unknown_writes.intersection_update(prev_unknown)
                del self.written_files[prev_written_len:]
            clobbers = exe in ("cp", "mv", "install") and not _has(opts, "n", "no-clobber")
            for d in dests:
                if UNKNOWN in d or has_glob(d):
                    self.path(w, d, "write", exe)
                    if clobbers:
                        self.overwrite(w, d, exe)
            self.track_transfer(
                w,
                pos,
                dests,
                exe,
                recursive=recursive,
                multi_dest=(explicit_target_dir or len(pos) > 1),
                no_target_dir=no_target_dir,
                clobbers=clobbers,
                track_copy=True,
                symlink=symlink,
                check_dest_paths=True,
            )
            return
        if exe in ("chmod", "chown", "chgrp") and not _has(opts, "reference"):
            mode_flag = exe == "chmod" and any(re.fullmatch(r"-[rwxXst,ugoa]+", a) for a in args)
            pos = pos if mode_flag else pos[1:]
        if exe in ("split", "csplit"):
            if _has(opts, "filter"):
                self.note(ask("exec.helper_program", "high", "split would start the given program.", raw))
            for p in pos[:1]:
                if p != "-":
                    self.path(w, p, "read", exe)
            pos = (pos[1:2] if exe == "split" else _values(opts, "f", "prefix")) or ["xx"]
        if exe == "mknod":
            pos = pos[:1]
        tee_clobbers = exe == "tee" and not _has(opts, "a", "append")
        tee_text = (ctx.text if ctx.text is not None else ctx.pipe_text) if exe == "tee" else None
        if tee_text is not None and (UNKNOWN in tee_text or SAFE in tee_text):
            tee_text = None
        sizes = _values(opts, "s", "size") if exe == "truncate" else []
        truncate_clobbers = exe == "truncate" and not (sizes and all(s.startswith("+") for s in sizes))
        for p in pos:
            self.path(w, p, "delete" if exe in ("unlink", "rmdir") else "write", exe)
            if (tee_clobbers or truncate_clobbers) and p != "-":
                self.overwrite(w, p, exe)
            if tee_text is not None and p != "-" and UNKNOWN not in p and not has_glob(p) and (w.cwd or p.startswith("/")):
                real = normalize(os.path.realpath(os.path.join(w.cwd or "/", plain(p))))
                body = plain(tee_text)
                prev = self.texts.get(real)
                if tee_clobbers:
                    self.texts[real] = body
                    self.unknown_writes.discard(real)
                    if (prev is None or prev == body) and real in self.writes:
                        self.writes.remove(real)
                else:
                    self.texts[real] = (prev + body) if prev is not None else body
                    self.unknown_writes.discard(real)

    def _ln(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "tS", ("target-directory", "suffix"))
        dests = _values(opts, "t", "target-directory")
        explicit_target_dir = bool(dests)
        if not dests and len(pos) > 1:
            dests, pos = pos[-1:], pos[:-1]
        eff_dests = dests or (["."] if len(pos) == 1 else [])
        prev_unknown = set(self.unknown_writes)
        for d in dests:
            self.path(w, d, "write", exe)
        prev_written_len = len(self.written_files)
        for p in pos:
            # A link to the outside would make every later path check meaningless.
            self.path(w, p, "write", exe)
            for d in eff_dests:
                if _has(opts, "s", "symbolic") and not p.startswith("/") and UNKNOWN not in p + d:
                    folder = d if os.path.isdir(os.path.join(w.cwd or "/", d)) else os.path.dirname(d)
                    self.path(w, os.path.join(folder, p), "write", exe)
        # Creating a link does not rewrite or create the target file itself.
        self.unknown_writes.intersection_update(prev_unknown)
        del self.written_files[prev_written_len:]
        self.track_transfer(
            w,
            pos,
            eff_dests,
            exe,
            multi_dest=explicit_target_dir or len(pos) > 1 or not dests,
            no_target_dir=_has(opts, "T", "no-target-directory"),
            clobbers=_has(opts, "f", "force"),
            track_copy=True,
            symlink=_has(opts, "s", "symbolic"),
        )

    def _compress(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "SoTbMD" if exe in ("zstd", "unzstd") else "SbT", ("suffix", "output-dir-flat", "threads"))
        kind = "read" if _has(opts, "c", "l", "t", "stdout", "to-stdout", "list", "test") else "write"
        decompressing = kind == "write" and (exe in ("gunzip", "bunzip2", "unxz", "unzstd") or _has(opts, "d", "decompress", "uncompress"))
        for p in pos:
            if p != "-":
                self.path(w, p, kind, exe)
                if decompressing and w.cwd and UNKNOWN not in p and not has_glob(p):
                    pp = plain(p)
                    for ext in (".gz", ".tgz", ".bz2", ".xz", ".zst", ".lzma", ".lz4", ".Z"):
                        if pp.endswith(ext) and len(pp) > len(ext):
                            out_name = pp[: -len(ext)] + (".tar" if ext == ".tgz" else "")
                            out_real = normalize(os.path.realpath(os.path.join(w.cwd, out_name)))
                            if in_scope(out_real, self.ws, self.pol):
                                self.record_produced(out_real)
                            break
        for v in _values(opts, "o", "output-dir-flat"):
            self.path(w, v, "write", exe)

    def _dd(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        oflags: set[str] = set()
        for a in args:
            key, _, value = a.partition("=")
            if key == "oflag" and value:
                oflags.update(plain(value).split(","))
        append = "append" in oflags
        for a in args:
            key, _, value = a.partition("=")
            if key == "of" and value:
                if plain(value).startswith("/dev/") and value not in ("/dev/null", "/dev/stdout"):
                    self.note(deny("sys.dd_destructive", "critical", "dd writing to a device is blocked.", raw))
                self.path(w, value, "write", exe)
                if not append:
                    self.overwrite(w, value, exe)
            elif key == "if" and value:
                self.path(w, value, "read", exe)
            elif UNKNOWN in a and "=" not in a.split(UNKNOWN)[0]:
                self.note(ask("path.unresolved", "medium", "dd argument cannot be checked before running.", raw))

    def _patch(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "idopBYzrFDgV", ("input", "directory", "output", "strip", "prefix", "suffix", "reject-file"))
        for v in _values(opts, "i", "input") + pos[1:2]:
            self.path(w, v, "read", exe)
        for v in _values(opts, "d", "directory", "o", "output", "r", "reject-file") + pos[:1]:
            if v != "-":
                self.path(w, v, "write", exe)
        base_dir = w.cwd
        dir_vals = _values(opts, "d", "directory")
        if dir_vals and w.cwd and UNKNOWN not in dir_vals[-1] and not has_glob(dir_vals[-1]):
            base_dir = normalize(os.path.realpath(os.path.join(w.cwd, plain(dir_vals[-1]))))
        self.track_patch_produced(w, _values(opts, "i", "input") + pos[1:2], ctx, base_dir=base_dir)

    def _rm(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, targets = split_options(args)
        recursive = _has(opts, "r", "R") or any(k and "recursive".startswith(k) and len(k) > 1 for k, _ in opts)
        force = _has(opts, "f") or any(k and "force".startswith(k) and len(k) > 1 for k, _ in opts)
        for t in targets:
            shown = plain(t).replace(UNKNOWN, "$?")
            if UNKNOWN not in t and (t.startswith("/") or w.cwd):
                text = plain(t)
                everything = re.sub(r"(?:^|(?<=/))(?:\*|\.\*|\.\[!\.\]\*|\?\*)/*$", "", text) if has_glob(t) else text
                real = normalize(os.path.realpath(os.path.join(w.cwd or "/", everything)))
                if real == "/" or real == self.home or is_within_workspace(self.ws, real):
                    self.note(deny("fs.destructive_rm", "critical", f"Broad destructive rm target blocked ({shown}).", raw))
            self.path(w, t, "delete", exe)
            wipes = recursive and force and not self.pol.allow_workspace_rm_rf
            self.lose(w, t, ask("fs.workspace_rm_rf", "medium", "Recursive forced delete inside workspace requires confirmation.", shown) if wipes else None)

    def _find(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        k = 0
        while k < len(args) and re.fullmatch(r"-[HLPD]|-O\d", args[k]):
            k += 1
        starts = []
        while k < len(args) and not args[k].startswith("-") and args[k] not in ("(", "!", ")"):
            starts.append(args[k])
            k += 1
        starts = starts or ["."]
        tests = args[k:]
        deletes = "-delete" in tests
        names = [plain(tests[j + 1]) for j, a in enumerate(tests[:-1]) if a in ("-name", "-iname", "-path", "-wholename", "-ipath")]
        for s in starts:
            runs = any(a in ("-exec", "-execdir", "-ok", "-okdir") for a in tests)
            self.path(w, s, "delete" if deletes else "use" if runs else "read", exe)
        if deletes:
            broad = not any(re.search(r"[A-Za-z0-9]", n) for n in names)
            simple = not broad and not any(a in ("-o", "-or", ",", "!", "-not", "-iname", "-path", "-wholename", "-ipath") for a in tests)
            for s in starts:
                self.lose(w, s, ask("fs.find_delete", "high", "find -delete without a name filter requires confirmation.", raw) if broad else None, names if simple else ())
        patterns: list[str] = []
        filtered = True  # every branch of the expression is limited by a name
        branch_named = False
        for j, a in enumerate([*tests, "-o"]):
            if a in ("-o", "-or", ","):
                filtered = filtered and branch_named
                branch_named = False
            elif a in ("-name", "-iname") and j + 1 < len(tests):
                patterns.append(tests[j + 1].lower() if a == "-iname" else tests[j + 1])
                branch_named = branch_named or tests[j - 1 : j] not in (["!"], ["-not"])
        j = 0
        while j < len(tests):
            a = tests[j]
            if a in ("-fprint", "-fprintf", "-fls", "-fprint0") and j + 1 < len(tests):
                self.path(w, tests[j + 1], "write", exe)
            if a in ("-files0-from", "-newer", "-samefile") and j + 1 < len(tests):
                self.path(w, tests[j + 1], "read", exe)
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                end = j + 1
                while end < len(tests) and tests[end] not in (";", "+"):
                    end += 1
                inner = tests[j + 1 : end]
                self._find_exec(inner, starts, patterns, filtered, w, ctx, execdir=a in ("-execdir", "-okdir"))
                j = end
            j += 1

    def _find_exec(
        self,
        inner: list[str],
        starts: list[str],
        names: list[str],
        filtered: bool,
        w: "World",
        ctx: "Ctx",
        execdir: bool = False,
    ) -> None:
        if not inner:
            return
        exe = inner[0].rsplit("/", 1)[-1]
        if _is_shell(exe) and any("{}" in a for a in inner):
            self.note(ask("obfuscation.dynamic_script", "high", "File names are inserted into a shell script.", " ".join(inner)))
        for s in starts:
            for name in names or [""]:
                found = s.rstrip("/") + "/" + name if name else s
                # Patterns given to -name are quoted in the shell but still match like globs.
                self._sub([a.replace("{}", plain(found)) for a in inner], w, ctx)
                if name:
                    probe = plain(name).replace("*", "").replace("?", "")
                    sensitive, why = check_sensitive_path(normalize("/_/" + probe), "/_")
                    why = why or pattern_hits_secret(activate_globs(plain(name)))
                    if (sensitive or why) and exe != "echo":
                        self.note(deny("path.sensitive_read", "critical", f"find passes sensitive files to {exe} ({why}).", plain(name)))
            if (
                any("{}" in a for a in inner)
                and self._has_session_written()
                and exe not in _METADATA_ONLY
                and exe not in _READERS
                and exe not in _SEARCH
                and exe not in _TEXT_ONLY
            ):
                self._find_exec_session_scripts(inner, s, names if filtered else [], w, ctx, execdir=execdir)
            if exe not in _METADATA_ONLY:
                self._tree(w, s, exe, tuple(plain(n) for n in names) if filtered else ())

    def _find_exec_session_scripts(
        self,
        inner: list[str],
        start: str,
        names: list[str],
        w: "World",
        ctx: "Ctx",
        execdir: bool = False,
    ) -> None:
        """Inspect session-written scripts matched by ``find ... -exec/-execdir``."""
        if UNKNOWN in start or (w.cwd is None and not start.startswith("/")):
            return
        session_paths = self.written | set(self.texts) | set(self.copies) | set(self.written_files)
        if not session_paths:
            return
        roots = expand_glob(start, w.cwd) if has_glob(start) else [start]
        if not roots:
            return
        root_reals = [normalize(os.path.realpath(os.path.join(w.cwd or "/", plain(r)))) for r in roots]
        active_names = [activate_globs(plain(n)) for n in names if UNKNOWN not in n]
        for real in sorted(session_paths):
            if not real or is_own_temp(real, self.ws, self.pol) or not self._is_session_written(real):
                continue
            if not any(is_within_workspace(real, rr) for rr in root_reals):
                continue
            if active_names:
                base = os.path.basename(real)
                if not any(glob_name_matches(pat, base) or glob_name_matches(pat, base.lower()) for pat in active_names):
                    continue
            if execdir:
                folder = os.path.dirname(real)
                run_w = replace(w, cwd=folder, lcwd=folder)
                sub_target = "./" + os.path.basename(real)
            else:
                run_w = w
                sub_target = real
            self._sub([a.replace("{}", sub_target) for a in inner], run_w, ctx)

    def _grep(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        short = "efgtTmABCrjMEd" if exe == "rg" else "efmABCdD"
        long = ("regexp", "file", "max-count", "after-context", "before-context", "context", "glob", "iglob", "type", "type-not", "include", "exclude", "exclude-from", "exclude-dir", "label", "color", "replace", "pre", "threads", "max-depth", "hostname-bin")
        opts, pos = split_options(args, short, long)
        if exe == "rg" and _has(opts, "pre", "hostname-bin"):
            self.note(ask("exec.helper_program", "high", "rg would start the given program.", raw))
        for v in _values(opts, "f", "file", "exclude-from"):
            if v != "-":
                self.path(w, v, "read", exe)
        files = pos if _has(opts, "e", "f", "regexp", "file", "files") else pos[1:]
        for p in files:
            if p != "-":
                self.path(w, p, "read", exe)
        include = tuple(plain(v) for v in _values(opts, "include"))
        if exe == "rg":
            unrestricted = _has(opts, "u", "uu", "uuu", ".", "hidden", "unrestricted")
            no_ignore = unrestricted or _has(opts, "no-ignore", "no-ignore-vcs", "no-ignore-dot", "no-ignore-global", "no-ignore-parent")
            for p in files or ["."]:
                self._tree(w, p, exe, include, git_only=not no_ignore, skip_hidden=not unrestricted)
            return
        recursive = _has(opts, "r", "R", "recursive", "dereference-recursive")
        if recursive or "recurse" in _values(opts, "d", "directories"):
            for p in files or ["."]:
                self._tree(w, p, exe, include)

    def _sed(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "efl", ("expression", "file", "line-length"), attached="i")
        scripts = _values(opts, "e", "expression")
        files = _values(opts, "f", "file")
        if not scripts and not files:
            scripts, pos = pos[:1], pos[1:]
        for f in files:
            if f == "-" or normalize(plain(f)).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                self.note(ask("exec.sed_script", "high", "The sed script comes from a data stream.", raw))
            else:
                self.own_script(w, f, [], ctx, "sed")
            self.path(w, f, "use", exe)
        in_place = _has(opts, "i") or any(k and len(k) > 1 and "in-place".startswith(k) for k, _ in opts)
        for p in pos:
            if p != "-":
                self.path(w, p, "write" if in_place else "read", exe)
                if in_place:
                    self.overwrite(w, p, exe)
        for s in scripts:
            understood, touched = sed_script_files(plain(s))
            for cmd, name in touched:
                if cmd == "e":
                    self.note(ask("exec.sed_execute", "high", "sed e runs a shell command.", raw))
                    if name:
                        self.run_text(name, [w], replace(ctx, depth=ctx.depth + 1))
                elif name:
                    self.path(w, name, "read" if cmd == "r" else "write", exe)
            if not understood or (UNKNOWN in s and re.search(UNKNOWN + r"[^/|,#]*$", s)):
                self.note(ask("exec.sed_script", "medium", "The sed script could not be checked.", raw))

    def _awk(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "fvFieEl", ("file", "assign", "field-separator", "include", "source", "exec", "load"), "opdDL")
        for k, v in opts:
            if v and k in ("o", "p", "d", "pretty-print", "profile", "dump-variables"):
                self.path(w, v, "write", exe)
        if _has(opts, "l", "load", "D", "debug"):
            self.note(ask("exec.helper_program", "high", "awk would load an extension or debugger commands.", raw))
        programs = _values(opts, "e", "source")
        files = _values(opts, "f", "file", "E", "exec")
        if not programs and not files:
            programs, pos = pos[:1], pos[1:]
        v_assigns = _values(opts, "v", "assign")
        awk_args: list[str] = [*v_assigns, *pos]
        awk_vars: dict[str, str] = {}
        awk_pos_files: list[str] = []
        for item in awk_args:
            if UNKNOWN in item:
                continue
            pi = plain(item)
            if re.match(r"[A-Za-z_]\w*=", pi):
                k, v = pi.split("=", 1)
                awk_vars[k] = v
            elif pi != "-":
                awk_pos_files.append(pi)
        env_map: dict[str, str] = {}
        for k, v in w.vars:
            if k in w.exported and UNKNOWN not in v and SAFE not in v:
                env_map[k] = plain(v)
        for k, v in ctx.env:
            if UNKNOWN not in v and SAFE not in v:
                env_map[k] = plain(v)
            else:
                env_map.pop(k, None)
        for v in _values(opts, "i", "include"):
            if v != "inplace":
                if v == "-" or normalize(plain(v)).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                    self.note(deny("exec.pipe_to_interpreter", "critical", f"Running {exe} include from a data stream is blocked.", raw))
                else:
                    self.own_script(w, v, awk_args, ctx, "awk")
                self.path(w, v, "use", exe)
        for p in programs:
            prog_text = plain(p)
            risk = awk_risk(prog_text) or ("dynamic program" if UNKNOWN in p else None)
            if DANGER_RE.search(prog_text) and risk:
                self.note(deny("interpreter.dangerous_oneliner", "critical", "awk program runs a command or opens a sensitive file.", raw))
            if (risk or re.search(r"@|\b(?:ARGV|SYMTAB|FUNCTAB)\b", prog_text)) and UNKNOWN not in p:
                acts = extract_script_actions("awk", prog_text, self.home, cwd=w.cwd or "", args=awk_pos_files, awk_vars=awk_vars or None, env_vars=env_map or None)
                for ap, pkind in acts.paths:
                    if ap and "\0" not in ap:
                        self.path(w, ap, "write" if pkind == "write" else "read", exe)
                for cmd in acts.shell_cmds:
                    if cmd and "\0" not in cmd:
                        self.run_text(cmd, [w.child(ctx.env)], replace(ctx, depth=ctx.depth + 1))
                for env_key in acts.secret_env:
                    self.note(deny("secret.env_access", "critical", f"awk program reads sensitive environment variable ({env_key}).", env_key))
                if acts.unverified and not risk:
                    risk = "file names or calls that are only known when it runs"
            if risk:
                self.note(ask("exec.awk_program", "high", f"awk program uses {risk}.", raw))
        in_place = "inplace" in _values(opts, "i", "include")
        for p in files:
            if p == "-" or normalize(plain(p)).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                self.note(deny("exec.pipe_to_interpreter", "critical", f"Running {exe} script from a data stream is blocked.", raw))
            else:
                self.own_script(w, p, awk_args, ctx, "awk")
            self.path(w, p, "use", exe)
        for p in pos:
            if p != "-" and not re.match(r"[A-Za-z_]\w*=", p):
                self.path(w, p, "write" if in_place else "read", exe)

    # -- archives

    def _tar(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        if args and not args[0].startswith("-") and re.fullmatch(r"[A-Za-z]+", args[0]):
            # Old-style bundle: values follow in letter order, not glued to the letters.
            letters, rest = args[0], args[1:]
            fixed: list[str] = []
            for ch in letters:
                fixed.append("-" + ch)
                if ch in "fCTXIbgHKNV" and rest:
                    fixed.append(rest.pop(0))
            args = fixed + rest
        long = ("file", "directory", "files-from", "exclude-from", "use-compress-program", "to-command", "checkpoint-action", "exclude", "transform", "xform", "strip-components", "info-script", "new-volume-script", "rsh-command", "rmt-command", "owner", "group", "mode", "mtime", "format", "listed-incremental", "index-file", "add-file")
        opts, pos = split_options(args, "fCTXIbgHKNVF", long)
        if _has(opts, "I", "use-compress-program", "to-command", "checkpoint-action", "info-script", "new-volume-script", "rsh-command", "rmt-command", "F"):
            values = _values(opts, "I", "use-compress-program", "checkpoint-action")
            if not values or any(v.rsplit("/", 1)[-1].split()[0:1] not in (["zstd"], ["pigz"], ["xz"], ["pbzip2"]) for v in values) or _has(opts, "to-command"):
                self.note(ask("exec.helper_program", "high", "tar would start the given program.", raw))
        if _has(opts, "P", "absolute-names"):
            self.note(ask("fs.archive_absolute", "high", "tar -P can write outside the workspace.", raw))
        orig_w = w
        for k, v in opts:
            if k in ("C", "directory") and v is not None:
                (w, *_), _ = self._cd_quiet(v, w)
                self.path(w, ".", "write" if _has(opts, "x", "extract", "get") else "read", "tar -C")
        for v in _values(opts, "g", "listed-incremental", "index-file", "one-top-level", "volno-file"):
            self.path(w, v, "write", exe)
        creating = _has(opts, "c", "r", "u", "A", "create", "append", "update", "catenate", "concatenate", "delete")
        base = w
        archive_vals = _values(opts, "f", "file")
        for v in archive_vals:
            if v != "-" and not (re.match(r"[^/]+:", v) and self._remote(v, raw)):
                self.path(base, v, "write" if creating else "read", exe)
        for v in _values(opts, "T", "files-from", "X", "exclude-from", "add-file"):
            if v != "-":
                self.path(w, v, "read", exe)
        if creating and "-" in _values(opts, "T", "files-from"):
            self._file_list(w, ctx, exe, raw)
        if _has(opts, "remove-files"):
            for p in pos:
                self.path(w, p, "delete", exe)
        if creating:
            deref = _has(opts, "h", "dereference")
            for p in pos:
                self.path(w, p, "read", exe)
                self._tree(w, p, exe, check_symlink_escape=deref)
            for v in archive_vals:
                if v != "-" and not re.match(r"[^/]+:", v):
                    arc_path = os.path.join(orig_w.cwd or "/", plain(v)) if orig_w.cwd and UNKNOWN not in v else v
                    self.record_archive_pack(w, arc_path, pos)
        elif _has(opts, "x", "extract", "get"):
            for expr in _values(opts, "transform", "xform"):
                if self._tar_transform_unsafe(expr):
                    self.note(deny("fs.archive_traversal", "critical", "tar --transform can rewrite extracted paths outside the workspace or to protected targets.", raw))
            self.path(w, "./x", "write", exe)
            strip_vals = _values(opts, "strip-components")
            strip = int(plain(strip_vals[-1])) if strip_vals and plain(strip_vals[-1]).isdigit() else 0
            arc_arg: str | None = next((v for v in archive_vals if v != "-" and not re.match(r"[^/]+:", v)), None)
            if arc_arg is not None and orig_w.cwd and UNKNOWN not in arc_arg and not has_glob(arc_arg):
                arc_arg = normalize(os.path.realpath(os.path.join(orig_w.cwd, plain(arc_arg))))
            elif arc_arg is None:
                arc_arg = ctx.stdin_file or ctx.pipe_file
            self.track_archive_extract(w, arc_arg, ".", pos, exe, strip_components=strip)

    @staticmethod
    def _tar_transform_unsafe(expr: str) -> bool:
        """True when a tar --transform/--xform sed expression can rewrite extracted paths dangerously."""
        if UNKNOWN in expr:
            return True
        text = plain(expr).strip()
        if not text.startswith("s") or len(text) < 4:
            return True
        delim = text[1]
        parts: list[str] = []
        cur: list[str] = []
        i = 2
        while i < len(text) and len(parts) < 2:
            ch = text[i]
            if ch == "\\" and i + 1 < len(text):
                cur.append(ch)
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == delim:
                parts.append("".join(cur))
                cur = []
                i += 1
                continue
            cur.append(ch)
            i += 1
        if len(parts) < 2:
            return True
        repl = parts[1]
        low = repl.lower()
        return (
            ".." in repl
            or repl.startswith("/")
            or "/.git" in low
            or low.startswith(".git")
            or "sitecustomize" in low
            or "usercustomize" in low
            or ".pth" in low
        )

    def _cd_quiet(self, target: str, w: "World", verb: str = "directory option") -> tuple[list["World"], list["World"]]:
        """Directory options (-C): same resolution as cd, reported by the caller."""
        if UNKNOWN in target or has_glob(target) or (w.cwd is None and not target.startswith("/")):
            self.note(ask("path.unknown_chdir", "high", "The directory being entered cannot be determined.", plain(target).replace(UNKNOWN, "$?")))
            return [replace(w, cwd=None, lcwd=None)], []
        real = normalize(os.path.realpath(os.path.join(w.cwd or "/", target)))
        self.path(w, target, "read", verb)
        return [replace(w, cwd=real, lcwd=real)], []

    def _remote(self, target: str, raw: str) -> bool:
        self.note(ask("net.outbound_request", "high", "The destination is on another machine.", raw))
        return True

    def _cpio(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "CDEFHIMORbfsxT", ("file", "directory", "pattern-file", "format", "owner", "io-size", "message"))
        archives = _values(opts, "F", "file", "O") if exe == "cpio" else _values(opts, "f")
        extracting = _has(opts, "i", "extract", "p", "pass-through") if exe == "cpio" else _has(opts, "r")
        for v in archives:
            self.path(w, v, "read" if extracting else "write", exe)
        for v in _values(opts, "I", "E", "pattern-file"):
            self.path(w, v, "read", exe)
        for v in _values(opts, "D", "directory"):
            (w, *_), _ = self._cd_quiet(v, w)
        if _has(opts, "o", "create", "p", "pass-through") or (exe == "pax" and _has(opts, "w")):
            if not pos or exe == "cpio":
                self._file_list(w, ctx, exe, raw)
        for p in pos:
            self.path(w, p, "write" if _has(opts, "p", "pass-through") else "read", exe)
        if extracting and not _has(opts, "t", "list", "p", "pass-through"):
            self.note(ask("fs.archive_absolute", "high", f"{exe} can write outside the workspace when it extracts.", raw))

    def _mktemp(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "p", ("suffix",))
        folders = _values(opts, "p", "tmpdir")
        for v in folders:
            self._write_unless_temp(w, v, exe)
        for p in pos:
            if "/" in p or UNKNOWN in p:
                self._write_unless_temp(w, os.path.dirname(p) or p, exe)

    def _sqlite(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        pos: list[str] = []
        texts: list[str] = [ctx.text] if ctx.text is not None else []
        i = 0
        while i < len(args):
            name = args[i].lstrip("-") if args[i].startswith("-") else ""
            i += 1
            if not name:
                pos.append(args[i - 1])
            elif name in ("cmd", "init", "separator", "newline", "nullvalue", "maxsize", "mmap", "vfs", "lookaside", "pagecache", "heap"):
                if name == "cmd":
                    texts += args[i : i + 1]
                elif name == "init" and i < len(args):
                    self.path(w, args[i], "read", exe)
                    self.note(ask("exec.database_shell", "high", "sqlite3 would run commands from a file.", raw))
                i += 2 if name in ("lookaside", "pagecache") else 1
            elif name.startswith("A") or name == "archive":
                self.note(ask("exec.database_shell", "high", "sqlite3 archive options read and write files.", raw))
        for p in pos[:1]:
            if p and not p.startswith(":memory:"):
                self.path(w, re.sub(r"^file:(?://(?=/))?|\?.*$", "", p) if p.startswith("file:") else p, "write", exe)
        for text in texts + pos[1:]:
            words = [line.split()[0] for line in plain(text).splitlines() if line.lstrip().startswith(".")]
            risky = any(word not in _SQLITE_SAFE_DOT for word in words)
            risky |= bool(re.search(r"(?i)\battach\b|\bvacuum\b.*\binto\b|\b(?:load_extension|readfile|writefile|edit|fsdir|zipfile|temp_store_directory)\b", text, re.S))
            if risky or UNKNOWN in text:
                self.note(ask("exec.database_shell", "high", "sqlite3 commands can run programs or touch other files.", raw))
        if ctx.piped:
            self.note(ask("exec.database_shell", "high", "sqlite3 would run commands from its input.", raw))

    def _zip(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "bnOPtxiTs", ("output-file", "out", "temp-path", "unzip-command"))
        if any(a.startswith("-TT") for a in args) or _has(opts, "unzip-command"):
            self.note(ask("exec.helper_program", "high", "zip would start the given program.", raw))
        for p in pos[:1] + _values(opts, "O", "output-file", "out"):
            if p != "-":
                self.path(w, p, "write", exe)
        if _has(opts, "@"):
            self._file_list(w, ctx, exe, raw)
        for p in pos[1:]:
            if p != "-":
                self.path(w, p, "delete" if _has(opts, "m", "move") else "read", exe)
                if _has(opts, "r", "R", "recurse-paths"):
                    self._tree(w, p, exe, check_symlink_escape=not _has(opts, "y", "symlinks"))
        if len(pos) >= 2 and pos[0] != "-":
            self.record_archive_pack(w, pos[0], pos[1:])

    def _unzip(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "dPx")
        for p in pos[:1]:
            self.path(w, p, "read", exe)
        if not _has(opts, "l", "p", "t", "v", "Z"):
            dirs = _values(opts, "d") or ["."]
            for d in dirs:
                self.path(w, d.rstrip("/") + "/x", "write", exe)
            if pos:
                self.track_archive_extract(w, pos[0], dirs[-1], pos[1:], exe)

    def _rsync(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        opts, pos = split_options(args, "efBTM", ("rsh", "rsync-path", "files-from", "exclude-from", "include-from", "exclude", "include", "filter", "log-file", "password-file", "partial-dir", "backup-dir", "temp-dir", "port", "chmod"))
        dest, sources = pos[-1:], pos[:-1] or pos
        for v in _values(opts, "files-from", "password-file"):
            if v == "-":
                self._file_list(w, ctx, exe, raw)
            else:
                self.path(w, v, "read", exe)
        for v in _values(opts, "log-file", "backup-dir", "temp-dir", "T"):
            self.path(w, v, "write", exe)
        remote = False
        local_sources: list[str] = []
        for p in sources:
            if _REMOTE_RE.fullmatch(plain(p)):
                remote = True
            else:
                self.path(w, p, "read", exe)
                local_sources.append(p)
        local_dests: list[str] = []
        for p in dest:
            if _REMOTE_RE.fullmatch(plain(p)):
                remote = True
                for s in sources:
                    self._tree(w, s, exe)
            else:
                self.path(w, p, "write", exe)
                local_dests.append(p)
        if local_sources and local_dests and len(pos) >= 2:
            self.track_transfer(
                w,
                local_sources,
                local_dests,
                exe,
                recursive=_has(opts, "r", "a", "recursive", "archive"),
                multi_dest=len(local_sources) > 1,
                clobbers=True,
                track_copy=True,
                rsync_mode=True,
            )
        if remote:
            self._remote("", raw)
        if _has(opts, "e", "rsh", "rsync-path") or any(k.startswith("del") or k == "remove-source-files" for k, _ in opts):
            self.note(ask("exec.rsync_options", "high", "rsync would delete files or start another program.", raw))

    # -- git

    def _git(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        i = 0
        other_tree = any(a.startswith(("--git-dir", "--work-tree")) for a in args) or any(k in ("GIT_DIR", "GIT_WORK_TREE") for k, _ in (*ctx.env, *w.vars))
        alt_git_dirs: list[str] = []
        env_git_dir = dict(ctx.env).get("GIT_DIR") or w.get("GIT_DIR")
        if env_git_dir:
            alt_git_dirs.append(env_git_dir)
        while i < len(args) and args[i].startswith("-"):
            tok = args[i]
            name, eq, value = tok.partition("=")
            takes = name in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env", "--super-prefix", "--attr-source")
            if takes and not eq and name != "--exec-path" and i + 1 < len(args):
                value = args[i + 1]
                i += 1
            elif name.startswith(("-c", "-C")) and len(name) > 2 and not name.startswith("--"):
                name, value = tok[:2], tok[2:]
            i += 1
            if name == "-C":
                (w, *_), _ = self._cd_quiet(value, w, "cd")  # what git does there is checked below
                if self.pol.strict and w.cwd and not is_within_workspace(w.cwd, self.ws):
                    self.note(deny("git.outside_workspace_chdir", "high", "git -C outside active workspace is blocked.", raw))
            elif name in ("--git-dir", "--work-tree"):
                self.path(w, value.rstrip("/") + "/x", "write", f"git {name}")
                if name == "--git-dir":
                    alt_git_dirs.append(value)
            elif name in ("-c", "--config-env"):
                if _GIT_EXEC_CONFIG_RE.match(plain(value)) or UNKNOWN in value.split("=")[0]:
                    self.note(deny("git.dangerous_config_override", "critical", "Git config execution override is blocked.", raw))
            elif name == "--exec-path" and eq:
                self.note(deny("git.dangerous_config_override", "critical", "Replacing git's own programs is blocked.", raw))
        for gd in dict.fromkeys(alt_git_dirs):
            self.check_alt_git_dir(w, gd, raw)
        if i >= len(args):
            return
        sub, rest = args[i], args[i + 1 :]
        if UNKNOWN in sub:
            self.note(ask("git.dynamic_subcommand", "high", "The git subcommand cannot be determined.", raw))
        if sub not in _GIT_READS:
            self._outside_cwd(w, f"git {sub}")
        flags = [a for a in rest if a.startswith("-")]
        letters = "".join(a[1:] for a in flags if not a.startswith("--"))
        longs = [a[2:].split("=")[0] for a in flags if a.startswith("--") and len(a) > 3]

        def long_opt(name: str) -> bool:
            return any(name.startswith(x) for x in longs)

        short, reads, writes, texts = _GIT_FILES.get(sub, ("", "", "", ""))
        opts, pos = split_options(rest, short, [n for n in f"{reads} {writes} {texts}".split() if len(n) > 1])
        roots = [w]
        if sub in ("fast-export", "fast-import", "checkout-index") and w.cwd:
            repo = self._repo_root(w)
            if repo != "." and repo != w.cwd:
                roots.append(replace(w, cwd=repo, lcwd=repo))
        for base_w in roots:
            for v in _values(opts, *reads.split()):
                if v != "-":
                    self.path(base_w, v, "read", f"git {sub}")
            for v in _values(opts, *writes.split()):
                self.path(base_w, v, "write", f"git {sub}")
        if any("ext::" in a or a.startswith("fd::") for a in rest) or _has(opts, "exec", "remote", "receive-pack", "upload-pack") and sub != "rebase":
            self.note(ask("git.helper_program", "high", "git would start another program or use another machine.", raw))
        self._git_losses(sub, opts, pos, rest, w, raw, other_tree)
        self._git_files(sub, opts, pos, w, ctx, raw)
        self.track_git_produced(sub, opts, pos, rest, w, ctx)

        if sub == "push":
            forced = "f" in letters or "d" in letters or long_opt("force") or long_opt("mirror") or long_opt("delete") or long_opt("prune")
            forced |= any(a.startswith("--force-") for a in flags) or any(a.startswith(("+", ":")) and len(a) > 1 for a in rest)
            if forced:
                self.note(deny("git.force_push", "high", "Rewriting or deleting remote git history is blocked.", raw))
            if any("://" in a or re.match(r"[^/\s]+@[^/\s]+:", a) or a.startswith("/") for a in rest) or (
                pos and (":" in pos[0] or any(c.isspace() for c in pos[0]))
            ):
                self.note(ask("net.outbound_request", "high", "Pushing to an address that is not a configured remote.", raw))
            if any(UNKNOWN in a for a in rest):
                self.note(ask("git.dynamic_push", "medium", "What is pushed cannot be determined.", raw))
        elif sub == "reset" and long_opt("hard"):
            self._git_wipe(w, other_tree, deny("git.reset_hard", "high", "Destructive git reset --hard is blocked.", raw))
        elif sub == "clean" and ("f" in letters or long_opt("force")) and "n" not in letters:
            self._git_wipe(w, other_tree, deny("git.clean_force", "high", "Destructive git clean is blocked.", raw))
        elif sub == "config":
            words = [a for a in pos if a not in ("set", "get", "list", "unset")]
            if _GIT_EXEC_CONFIG_RE.match(plain(words[0]) if words else "") and len(words) > 1:
                self.note(deny("git.dangerous_config_override", "critical", "This git setting runs programs later.", raw))
            if long_opt("edit") or "e" in letters:
                self.note(ask("git.config_edit", "medium", "Editing git config requires approval.", raw))
            for v in _values(opts, "f", "file"):
                self.path(w, v, "write", "git config")
            read_only = (
                "l" in letters
                or any(long_opt(x) for x in ("list", "get", "get-all", "get-regexp", "get-urlmatch", "get-color", "get-colorbool"))
                or pos[:1] in (["get"], ["list"])
                or (
                    len(pos) <= 1
                    and not any(long_opt(x) for x in ("unset", "unset-all", "remove-section", "rename-section", "add", "replace-all"))
                    and pos[:1] not in (["set"], ["unset"])
                )
            )
            if not read_only:
                if long_opt("global"):
                    self.path(w, os.path.join(self.home, ".gitconfig"), "write", "git config")
                elif long_opt("system"):
                    self.path(w, "/etc/gitconfig", "write", "git config")
            return
        elif sub in ("filter-branch", "filter-repo", "daemon", "instaweb", "send-email"):
            self.note(ask("git.risky_subcommand", "high", f"git {sub} requires approval.", raw))
        elif sub == "remote" and pos[:1] in (["add"], ["set-url"]) and any(UNKNOWN in a or SAFE in a for a in rest):
            self.note(ask("git.helper_program", "high", "The remote URL cannot be verified.", raw))
        if sub in ("clone", "init", "worktree"):
            targets = pos[1:2] if sub != "init" else pos[:1]
            if sub == "clone" and pos and not _REMOTE_RE.fullmatch(plain(pos[0])) and "://" not in pos[0]:
                self.path(w, pos[0], "read", "git clone")
            for t in targets:
                if sub != "worktree" or pos[0] in ("add", "move", "remove"):
                    self.path(w, t, "write", f"git {sub}")
            if sub == "worktree" and pos[:1] == ["move"]:
                self.path(w, pos[-1], "write", "git worktree")
            if w.cwd and not targets and sub != "worktree" and not in_scope(w.cwd, self.ws, self.pol):
                self.path(w, ".", "write", f"git {sub}")
            if sub == "clone":
                for cfg in _values(opts, "c", "config"):
                    if _GIT_EXEC_CONFIG_RE.match(plain(cfg)) or UNKNOWN in cfg.split("=")[0]:
                        self.note(deny("git.dangerous_config_override", "critical", "Git clone config execution override is blocked.", raw))
                    else:
                        self.note(ask("git.helper_program", "high", "git clone config override requires approval.", raw))
            if sub in ("clone", "init") and (_has(opts, "template") or any(a.startswith("--template") for a in rest)):
                self.note(ask("git.helper_program", "high", f"git {sub} --template copies hooks into the new repository.", raw))
            for a in rest:
                if a.startswith("--upload-pack") or a.startswith("ext::") or (sub == "clone" and a in ("-u", "-c", "--config")):
                    self.note(ask("git.helper_program", "high", "git would start another program.", raw))
            return
        if sub in ("fetch", "pull", "ls-remote") and (long_opt("upload-pack") and any("upload" in a for a in longs) or any(a.startswith("ext::") for a in rest)):
            self.note(ask("git.helper_program", "high", "git would start another program.", raw))
        if sub == "rebase":
            for k, a in enumerate(rest):
                if a in ("-x", "--exec") and k + 1 < len(rest):
                    self.run_text(rest[k + 1], [w], replace(ctx, depth=ctx.depth + 1))
                elif a.startswith("--exec="):
                    self.run_text(a[7:], [w], replace(ctx, depth=ctx.depth + 1))
        if (sub == "submodule" and "foreach" in rest) or (sub == "bisect" and rest[:1] == ["run"]):
            start = rest.index("foreach") + 1 if sub == "submodule" else 1
            tail = [a for a in rest[start:] if a not in ("--recursive", "--quiet")]
            if len(tail) == 1:
                self.run_text(tail[0], [w], replace(ctx, depth=ctx.depth + 1))
            else:
                self._sub(tail, w, ctx)
        if sub == "grep" and any(a.startswith(("-O", "--open-files-in-pager")) for a in rest):
            self.note(ask("git.helper_program", "high", "git grep would start another program.", raw))
        if sub in ("difftool", "mergetool"):
            self.note(ask("git.helper_program", "medium", f"git {sub} starts another program.", raw))

        reads_content = sub in ("show", "diff", "blame", "annotate", "cat-file", "add", "stage", "hash-object", "archive", "stash", "update-index", "grep")
        changes = sub in ("checkout", "restore", "rm", "mv", "apply", "am")
        if not (reads_content or changes):
            return
        skip = False
        for a in rest:
            if skip:
                skip = False
                continue
            if a in ("-b", "-B", "-m", "--message", "-s", "--source"):
                skip = True
                continue
            if a.startswith("-") or a == "" or (sub == "grep" and a not in pos):
                continue
            target = a.split(":", 1)[1] if ":" in a and not a.startswith(":") else a
            if UNKNOWN in target:
                self.path(w, target, "read", f"git {sub}")
            if not target or UNKNOWN in target:
                continue
            full = normalize(os.path.join(w.cwd or "/_", plain(target)))
            real = os.path.realpath(full)
            sensitive, why = check_sensitive_path(full, real, self.ws)
            if sensitive and reads_content:
                self.note(deny("path.sensitive_read", "critical", f"git {sub}: sensitive path blocked ({why}).", raw))
            elif sensitive:
                self.note(ask("path.sensitive_write", "high", f"git {sub}: sensitive path requires approval ({why}).", raw))
            if changes and real in self.pol.protected_paths:
                self.note(deny("path.protected", "critical", "The active policy file must not be changed.", raw))
            if (has_glob(target) or os.path.lexists(full)) and (reads_content or changes):
                if self.pol.extra_denied_paths or not in_scope(real, self.ws, self.pol) or has_glob(target):
                    self.path(w, target, "write" if sub in ("rm", "mv") else "read", f"git {sub}")

    def _git_wipe(self, w: "World", other_tree: bool, dec: Any) -> None:
        """reset --hard and clean -f: fine once the work tree is saved."""
        if not self.pol.backup or not w.cwd or other_tree:
            self.note(dec)
            return
        self.lose(w, self._repo_root(w), ask(dec.rule_id, "high", "This throws away uncommitted work and it could not be backed up.", dec.evidence), repo=True)

    def _git_losses(self, sub: str, opts: Opts, pos: list[str], rest: list[str], w: "World", raw: str, other_tree: bool = False) -> None:
        """Ask before git throws away work that is not stored in any commit."""
        force = _has(opts, "f") or any(k and len(k) > 1 and "force".startswith(k) for k, _ in opts)
        lost = False
        if sub == "checkout":
            new_branch = _has(opts, "b", "B", "orphan", "t", "track", "d", "detach")
            after = rest[rest.index("--") + 1 :] if "--" in rest else []
            single = len(pos) == 1 and (has_glob(pos[0]) or pos[0].startswith(":") or os.path.lexists(os.path.join(w.cwd or "/_", plain(pos[0]))))
            lost = force or bool(after) or _has(opts, "p", "patch", "pathspec-from-file") or (not new_branch and (len(pos) > 1 or single))
        elif sub == "switch":
            lost = force or _has(opts, "discard-changes")
        elif sub == "restore":
            lost = not _has(opts, "S", "staged") or _has(opts, "W", "worktree")
        elif sub == "read-tree":
            lost = _has(opts, "u", "reset")
        elif sub == "reset":
            lost = _has(opts, "merge")
        elif sub in ("checkout-index", "worktree"):
            lost = force and pos[:1] != ["add"]
        elif sub == "rm" and not _has(opts, "cached", "n", "dry-run"):
            broad = any(has_glob(p) or os.path.realpath(os.path.join(w.cwd or "/", plain(p))) == self.ws for p in pos)
            lost = force or (_has(opts, "r") and broad)
        elif sub == "stash":
            lost = pos[:1] in (["drop"], ["clear"])
        elif sub == "reflog":
            lost = pos[:1] in (["expire"], ["delete"])
        elif sub == "gc":
            lost = any(k == "prune" and v in ("now", "all") for k, v in opts)
        elif sub == "prune":
            lost = not _has(opts, "n", "dry-run")
        if not lost:
            return
        dec = ask("git.discard_changes", "medium", f"git {sub} can throw away work that was not committed.", raw)
        if sub not in ("checkout", "switch", "restore", "reset", "checkout-index", "rm") or not w.cwd or other_tree:
            self.note(dec)  # stashes and old commits are not files
            return
        named = rest[rest.index("--") + 1 :] if "--" in rest else pos
        exact = bool(named) and all(UNKNOWN not in p and not has_glob(p) and os.path.lexists(os.path.join(w.cwd, plain(p))) for p in named)
        for p in named if exact and (sub != "checkout" or "--" in rest) else [self._repo_root(w)]:
            self.lose(w, p, dec, repo=True)

    def _git_files(self, sub: str, opts: Opts, pos: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        """Subcommands that read ordinary files or write files named by an operand."""
        verb = f"git {sub}"
        if sub.startswith("credential"):
            self.note(ask("git.credentials", "high", "git credential helpers print or store passwords.", raw))
        if sub == "checkout-index":
            repo = self._repo_root(w) if w.cwd else "."
            bases = [w] + ([replace(w, cwd=repo, lcwd=repo)] if repo != "." and repo != w.cwd else [])
            for base_w in bases:
                for v in [v for k, v in opts if k == "prefix" and v]:
                    self.path(base_w, v + "x", "write", verb)
        if sub == "bundle" and len(pos) > 1 and pos[1] != "-":
            self.path(w, pos[1], "write" if pos[0] == "create" else "read", verb)
        if sub == "apply" and _has(opts, "unsafe-paths"):
            self.note(ask("fs.archive_absolute", "high", "git apply could change files outside the repository.", raw))
        plain_files = _has(opts, "no-index", "untracked", "no-exclude-standard")
        if sub == "grep":
            targets = pos if _has(opts, "e", "f") else pos[1:]
            pos[:] = targets
            if plain_files:
                for p in targets:
                    self.path(w, p, "read", verb)
                for p in targets or ["."]:
                    self._tree(w, p, verb, git_only=not _has(opts, "no-index", "no-exclude-standard"))
        elif sub == "diff" and plain_files:
            for p in pos:
                if p != "-":
                    self.path(w, p, "read", verb)
                    self._tree(w, p, verb)
        elif sub in ("add", "stage") and not _has(opts, "n", "dry-run", "u", "update"):
            for p in pos or ([self._repo_root(w)] if _has(opts, "A", "all") else []):
                self._tree(w, p, verb, git_only=not _has(opts, "f", "force"))
        elif sub == "stash" and pos[:1] in ([], ["push"], ["save"]):
            if _has(opts, "a", "all"):
                self._tree(w, self._repo_root(w), verb)
            elif _has(opts, "u", "include-untracked"):
                self._tree(w, self._repo_root(w), verb, git_only=True)

    @staticmethod
    def _repo_root(w: "World") -> str:
        """git stash and git add -A cover the whole repository, also from a subdirectory."""
        cur = w.cwd or "."
        while not os.path.lexists(os.path.join(cur, ".git")):
            if cur in ("/", ".", ""):
                return "."
            cur = os.path.dirname(cur)
        return cur

    # -- network

    def _http_common(self, exe: str, uploads: list[tuple[str, str]], data: bool, w: "World", ctx: "Ctx", raw: str, local: bool = False, hosts: str = "") -> None:
        if ctx.piped or ctx.text is not None:
            if data or not self.pol.allow_network or exe not in ("curl", "wget"):
                self.note(deny("net.piped_exfiltration", "critical", f"Piping local command output into {exe} is blocked.", raw))
        for _, f in uploads:
            if f in ("-", ""):
                continue
            self.path(w, f, "read", f"{exe} upload")
            full = os.path.realpath(os.path.join(w.cwd or "/", plain(f)))
            if not in_scope(full, self.ws, self.pol):
                self.note(deny("net.secret_file_exfiltration", "critical", f"Uploading an external file via {exe} is blocked.", raw))
            if not self.pol.allow_network:
                self.note(deny("net.file_upload_blocked", "high", f"File upload via {exe} is blocked by policy.", raw))
        if data and not self.pol.allow_network:
            self.note(deny("net.outbound_data_post", "high", f"Outbound data submission via {exe} is blocked by policy.", raw))
        if not self.pol.allow_network and not local:
            self.note(ask("net.outbound_request", "medium", f"Outbound network call via {exe} requires approval.", raw, ("host", hosts)))

    def _curl(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        long = (
            "data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "json", "form", "form-string", "upload-file", "url-query",
            "config", "output", "output-dir", "dump-header", "cookie", "cookie-jar", "header", "proxy-header", "write-out", "url", "request",
            "user", "user-agent", "referer", "max-time", "connect-timeout", "retry", "retry-delay", "retry-max-time", "proxy", "cacert",
            "capath", "cert", "key", "netrc-file", "trace", "trace-ascii", "stderr", "range", "resolve", "interface", "limit-rate",
            "max-filesize", "max-redirs", "unix-socket", "quote", "libcurl", "etag-save", "etag-compare", "hsts", "alt-svc", "variable",
        )
        opts, pos = split_options(args, "AbcCdDeEFhHKmoPQrtTuUwxXyYz", long)
        uploads: list[tuple[str, str]] = []
        data = False
        for k, v in opts:
            if v is None:
                continue
            if k in ("d", "data", "data-ascii", "data-binary", "json", "url-query", "variable"):
                data = data or k not in ("url-query", "variable")
                if v.startswith("@") or (k == "variable" and "@" in v):
                    uploads.append((k, v.split("@", 1)[1]))
            elif k == "data-urlencode":
                data = True
                if "@" in v and "=" not in v.split("@", 1)[0]:
                    uploads.append((k, v.split("@", 1)[1]))
            elif k in ("F", "form"):
                data = True
                value = v.split("=", 1)[-1]
                if value[:1] in "@<" and value:
                    uploads.extend((k, f.strip('"')) for f in value[1:].split(";", 1)[0].split(","))
            elif k in ("data-raw", "form-string"):
                data = True
            elif k in ("T", "upload-file"):
                data = True
                uploads.append((k, v))
            elif k in ("H", "header", "proxy-header", "w", "write-out") and v.startswith("@"):
                uploads.append((k, v[1:]))
            elif k in ("K", "config"):
                self.path(w, v, "read", exe) if v != "-" else None
                self.note(ask("net.config_file", "high", "curl options come from a file.", raw))
            elif k in ("b", "cookie", "cacert", "netrc-file", "etag-compare", "cert", "E", "key") and "=" not in v:
                self.path(w, v, "read", exe)
            elif k in ("o", "output", "output-dir", "D", "dump-header", "c", "cookie-jar", "trace", "trace-ascii", "stderr", "libcurl", "etag-save", "hsts", "alt-svc"):
                if v not in ("-", "%"):
                    self.path(w, v, "write", exe)
            elif k == "url":
                pos.append(v)
        if _has(opts, "O", "remote-name", "remote-name-all") and not _has(opts, "output-dir"):
            self.path(w, "./download", "write", exe)
        for u in pos:
            if plain(u).lower().startswith("file:"):
                self.path(w, re.sub(r"(?i)^file:(?://[^/]*)?", "", u), "read", exe)
        # A plain GET to this machine: no redirects, no other method, no proxy, no name tricks.
        plain_get = {"s", "S", "f", "v", "i", "I", "N", "m", "o", "w", "silent", "show-error", "fail", "max-time", "connect-timeout", "output", "write-out", "head", "include", "retry", "retry-delay", "retry-connrefused"}
        env_override = any(k.upper() in _CURL_ENV for k, _ in (*ctx.env, *w.vars))
        local = not self.pol.strict and not env_override and bool(pos) and all(k in plain_get for k, _ in opts) and all(UNKNOWN not in u and _LOCAL_URL_RE.fullmatch(plain(u)) for u in pos)
        hosts = "" if env_override or not all(k in plain_get | _CURL_GET for k, _ in opts) else _host_names(pos)
        self._http_common(exe, uploads, data, w, ctx, raw, local, hosts)

    def _wget(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        long = (
            "post-file", "body-file", "post-data", "body-data", "output-document", "directory-prefix", "output-file", "append-output",
            "input-file", "config", "execute", "load-cookies", "save-cookies", "use-askpass", "header", "method", "timeout", "tries",
            "user", "password", "user-agent", "referer", "certificate", "private-key", "ca-certificate", "wait", "level", "warc-file",
        )
        opts, urls = split_options(args, "OPoaietTUwQlARDIXB", long)
        uploads = [(k, v) for k, v in opts if k in ("post-file", "body-file") and v is not None]
        data = bool(uploads) or _has(opts, "post-data", "body-data")
        for v in _values(opts, "O", "output-document", "P", "directory-prefix", "o", "output-file", "a", "append-output", "save-cookies", "warc-file"):
            if v != "-":
                self.path(w, v, "write", exe)
        if not _has(opts, "O", "output-document", "P", "directory-prefix"):
            self.path(w, "./download", "write", exe)
        for v in _values(opts, "i", "input-file", "load-cookies", "private-key", "certificate", "config"):
            if v != "-":
                self.path(w, v, "read", exe)
        if _has(opts, "e", "execute", "use-askpass", "config"):
            self.note(ask("net.config_file", "high", "wget options can start programs or change its behaviour.", raw))
        env_override = any(k.upper() in _CURL_ENV or k.upper() == "WGETRC" for k, _ in (*ctx.env, *w.vars))
        simple = {"q", "O", "P", "c", "nv", "output-document", "directory-prefix", "quiet", "continue", "timeout", "tries", "T", "t", "show-progress"}
        self._http_common(exe, uploads, data, w, ctx, raw, hosts="" if env_override or not all(k in simple for k, _ in opts) else _host_names(urls))

    # -- system and containers

    def _systemctl(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        words = [a for a in args if not a.startswith("-")]
        verb = words[0] if words else "list-units"
        if verb in ("poweroff", "reboot", "halt", "kexec", "suspend", "hibernate", "rescue", "emergency", "isolate", "exit"):
            self.note(deny("sys.destructive_binary", "critical", f"systemctl {verb} is blocked.", raw))
        if verb not in ("status", "show", "cat", "is-active", "is-enabled", "is-failed", "list-units", "list-timers", "list-unit-files", "list-dependencies"):
            self.note(ask("sys.service_change", "high", f"systemctl {verb} changes system services.", raw, ("command", raw)))

    def _container(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        words = [a for a in args if not a.startswith("-")]
        if any(x in words[:2] for x in ("run", "create", "exec")):
            mounts = any(re.match(r"-[a-z]*v|--volume|--mount|--privileged|--pid|--device|--cap-add|--security-opt|--net=?host|--env-file", a) for a in args)
            if mounts:
                self.note(ask("container.host_access", "high", f"{exe} gives the container access to the host.", raw))
        if words[:1] in (["cp"], ["push"], ["save"], ["export"], ["login"]):
            self.note(ask("container.data_transfer", "medium", f"{exe} {words[0]} moves data in or out.", raw, ("command", raw)))
        for a in args:
            self._maybe_path(a, w, exe)

    # -- interpreters

    def _interpreter(self, exe: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        python = bool(_PYTHON_RE.fullmatch(exe))
        js = exe in ("node", "nodejs", "bun", "deno")
        if python and self._has_session_written():
            self.check_python_startup_hooks(w, ctx)
        code_letters, value_letters, attached = {
            "perl": ("eE", "IMm", "i0lCxD"),
            "ruby": ("e", "IrCEW", "i0xK"),
            "php": ("rBRE", "cdzS", ""),
            "lua": ("e", "l", ""),
            "luajit": ("e", "ljb", ""),
        }.get(exe, ("c", "WXm", "") if python else ("ep", "rC", "") if js else ("ec", "", ""))
        snippets: list[str] = []
        files: list[str] = []
        module = None
        in_place = False
        run_script: str | None = None
        js_tests = False
        i = 0
        if exe == "deno" and args[:1] == ["eval"]:
            snippets += [a for a in args[1:] if not a.startswith("-")][:1]
            i = len(args)
        while i < len(args):
            tok = args[i]
            i += 1
            if tok == "--":
                files += args[i:]
                break
            if tok.startswith("--"):
                name, eq, value = tok[2:].partition("=")
                if name in ("eval", "print", "run") and not (name == "run" and js):
                    if not eq and i < len(args):
                        value = args[i]
                        i += 1
                    snippets.append(value)
                elif name == "run" and exe in ("node", "nodejs"):
                    if not eq and i < len(args):
                        value = args[i]
                        i += 1
                    run_script = value
                elif name == "test" and exe in ("node", "nodejs"):
                    js_tests = True
                elif name in ("require", "import", "preload", "loader", "experimental-loader"):
                    if not eq and i < len(args):
                        value = args[i]
                        i += 1
                    self._preload(exe, value, w, ctx, js)
                    if value.startswith(("data:", "http")):
                        snippets.append("import " + value)
                elif exe == "bun" and name == "cwd":
                    if not eq and i < len(args):
                        value = args[i]
                        i += 1
                    if value:
                        (w, *_), _ = self._cd_quiet(value, w)
                elif (python and name == "check-hash-based-pycs") or (
                    js
                    and name
                    in (
                        "env-file", "env-file-if-exists", "conditions", "input-type", "title", "redirect-warnings",
                        "diagnostic-dir", "max-old-space-size", "inspect", "inspect-brk", "inspect-port", "watch-path",
                        "test-reporter", "test-reporter-destination", "cpu-prof-dir", "heap-prof-dir", "openssl-config",
                        "dns-result-order", "icu-data-dir", "test-name-pattern",
                    )
                ):
                    if not eq and i < len(args):
                        value = args[i]
                        i += 1
                    if name in ("env-file", "env-file-if-exists") and value:
                        self.path(w, value, "read", exe)
                    elif value:
                        self._maybe_path(value, w, exe)
                else:
                    self._maybe_path(tok, w, exe)
                continue
            if tok.startswith("-") and len(tok) > 1:
                j = 1
                stop = False
                while j < len(tok) and not stop:
                    ch = tok[j]
                    j += 1
                    if ch in code_letters:
                        if js and tok[j : j + 1] in ("p", "e"):
                            j += 1
                        value = tok[j:]
                        if not value and i < len(args):
                            value = args[i]
                            i += 1
                        snippets.append(value)
                        stop = True
                    elif ch in attached:
                        in_place |= ch == "i"
                        # perl -pie / -0777ne: digits belong to the switch, letters go on.
                        if ch in "0l":
                            while j < len(tok) and tok[j].isalnum() and tok[j] in "0123456789abcdefABCDEFx" and tok[j] not in code_letters:
                                j += 1
                        else:
                            stop = True
                    elif ch in value_letters:
                        value = tok[j:]
                        if not value and i < len(args):
                            value = args[i]
                            i += 1
                        if ch == "m" and python:
                            module = value
                        elif js and ch == "r" and value:
                            self._preload(exe, value, w, ctx, js)
                        elif exe in ("perl", "ruby") and ch in "Mmr":
                            snippets.append("use " + value)
                        stop = True
                if python and (module or snippets):
                    files += args[i:]
                    break
                continue
            files += args[i - 1 :]
            break

        if run_script is not None:
            self.check_package_json("node", w, [run_script], ctx)
            self.opaque = True
            if not self.pol.strict:
                self._outside_cwd(w, exe)
            for f in files:
                self._maybe_path(f, w, exe)
            return
        if exe == "deno" and files[:1] == ["task"]:
            self.check_package_json(exe, w, files[1:], ctx)
        if js_tests or (exe in ("bun", "deno") and files[:1] == ["test"]):
            self.check_js_tests(exe, files if js_tests else files[1:], w, ctx)
            if js_tests and not files:
                self.opaque = True
                return

        from_stdin = False
        stdin_scratch = False
        if ctx.text is not None and not snippets and not module and files[:1] in ([], ["-"]):
            snippets.append(ctx.text)
            from_stdin = True
        elif ctx.stdin_file is not None and not snippets and not module and files[:1] in ([], ["-"]):
            if normalize(plain(ctx.stdin_file)).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                self.note(deny("exec.pipe_to_interpreter", "critical", f"Running {exe} on a data stream is blocked.", raw))
            elif python:
                stdin_args = files[1:] if files[:1] == ["-"] else files
                stdin_scratch = self.own_script(w, ctx.stdin_file, stdin_args, ctx, "python")
                if not stdin_scratch:
                    self.check_preexisting_script(w, ctx.stdin_file, stdin_args, ctx, "python")
                    self.opaque = True
                    self.path(w, ctx.stdin_file, "use", exe)
            else:
                stdin_args = files[1:] if files[:1] == ["-"] else files
                self.own_script(w, ctx.stdin_file, stdin_args, ctx, exe)
                self.opaque = True
                self.path(w, ctx.stdin_file, "use", exe)
        elif ctx.piped and not snippets and not module and files[:1] in ([], ["-"], ["/dev/stdin"]):
            self.note(deny("exec.pipe_to_interpreter", "critical", f"Piping untrusted code into {exe} is blocked.", raw))
        if python and bool(files) and not snippets and not module and not in_place:
            if normalize(plain(files[0])).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                self.note(deny("exec.pipe_to_interpreter", "critical", f"Running {exe} on a data stream is blocked.", raw))
        scratch = stdin_scratch or (
            python and bool(files) and not snippets and not module and not in_place and self.own_script(w, files[0], files[1:], ctx, "python")
        )
        if python and bool(files) and not snippets and not module and not in_place and not scratch:
            self.check_preexisting_script(w, files[0], files[1:], ctx, "python")
        if python and bool(files) and not snippets and not module and not in_place and has_glob(files[0]):
            if not (expand_glob(files[0], w.cwd) or self._matching_session_scripts(w, files[0])):
                for idx in range(1, len(files)):
                    self.own_script(w, files[idx], files[idx + 1 :], ctx, "python")
                    if not has_glob(files[idx]) or expand_glob(files[idx], w.cwd) or self._matching_session_scripts(w, files[idx]):
                        break
        if not python and bool(files) and not snippets and not module and not in_place:
            script_file = files[0]
            script_args = files[1:]
            if exe in ("deno", "bun") and script_file == "run":
                script_file = ""
                script_args = []
                for idx_f, a in enumerate(files[1:], 1):
                    if not a.startswith("-"):
                        script_file = a
                        script_args = files[idx_f + 1 :]
                        break
            if script_file and script_file != "-":
                if normalize(plain(script_file)).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
                    self.note(deny("exec.pipe_to_interpreter", "critical", f"Running {exe} on a data stream is blocked.", raw))
                self.own_script(w, script_file, script_args, ctx, exe)
        if python and files and not snippets and not module and not in_place and w.cwd and UNKNOWN not in files[0] and not has_glob(files[0]):
            main = os.path.join(w.cwd, plain(files[0]), "__main__.py")
            if os.path.isfile(main):
                self.run_python_file(normalize(os.path.realpath(main)), files[1:], w, ctx)
            else:
                self.inspect_python_zipapp(w, files[0], files[1:], ctx)
        if python and module in ("zipfile", "tarfile") and not snippets and not in_place:
            self._python_archive_module(module, files, w, ctx, raw)
        if python and module and not snippets and not in_place and not self.run_python_module(module, files, w, ctx):
            if module not in _RUNNERS or not self.environment_command(module, files, w, ctx):
                self.check_launched_code(module, files, w, ctx)
        self.opaque |= bool(module)
        if not self.pol.strict and not scratch and (files or not snippets):
            if files[:1] not in ([], ["-"]) or module or not snippets:
                self._outside_cwd(w, exe)
        for code in snippets:
            text = plain(code)
            snippet_args = files[1:] if from_stdin and files[:1] == ["-"] else files
            if python and not self.pol.strict and UNKNOWN not in code and SAFE not in code:
                used = python_file_use(text, snippet_args)
                if used is not None:
                    self.inspected_scripts.append("<inline:python>")
                    for name, kind in used:
                        self.path(w, name, kind, "Python file")
                    continue
            if python and UNKNOWN not in code and SAFE not in code:
                self.record_python_inline_writes(w, text, [plain(a) for a in snippet_args if UNKNOWN not in a])
            self.opaque = True
            hit = DANGER_RE.search(text) or (exe in ("perl", "ruby", "php") and re.search(r"`|\bqx\b", text))
            if hit and (self.pol.strict or not python or ALWAYS_BAD_RE.search(text)):
                self.note(deny("interpreter.dangerous_oneliner", "critical", f"Inline {exe} code uses blocked primitive ({hit.group(0)}).", text[:120]))
            harmless = UNKNOWN not in code and ((python and python_is_harmless(text)) or (js and javascript_is_harmless(text)))
            if not harmless:
                self.note(ask("interpreter.unverified_code", "high", f"Inline {exe} code is not provably harmless.", text[:120]))
        help_only = files in (["-h"], ["--help"])
        if module in ("http.server", "smtplib", "ftplib", "webbrowser") and not help_only:
            self.note(ask("net.outbound_request", "high", f"python -m {module} opens the network.", raw))
        if module in ("timeit", "code", "pdb", "runpy", "cProfile", "profile", "trace", "asyncio", "doctest", "pydoc") and not help_only:
            self.note(ask("interpreter.unverified_code", "high", f"python -m {module} runs code from its arguments.", raw))
        for k, f in enumerate(files):
            if in_place:
                self.path(w, f, "write", exe)
            elif k == 0 and not snippets and not module and f != "-":
                if scratch:
                    return
                self.opaque = True
                self.path(w, f, "use", exe)
            elif f != "-":
                self._maybe_path(f, w, exe)

    def _preload(self, exe: str, value: str, w: "World", ctx: "Ctx", js: bool) -> None:
        """Code that an interpreter loads before the program."""
        self._maybe_path(value, w, exe)
        if value and js:
            if plain(value) == "dotenv/config":
                self.path(w, ".env", "read", exe)  # the same as --env-file=.env
            self.own_script(w, value, [], ctx, exe)

    def _python_archive_module(self, module: str, args: list[str], w: "World", ctx: "Ctx", raw: str) -> None:
        """Inspect ``python -m zipfile`` and ``python -m tarfile`` create/extract/list operations."""
        verb = f"python -m {module}"
        mode = ""
        mode_args: list[str] = []
        i = 0
        while i < len(args):
            tok = args[i]
            i += 1
            if tok in ("-e", "--extract"):
                mode = "extract"
                while i < len(args) and not args[i].startswith("-"):
                    mode_args.append(args[i])
                    i += 1
            elif tok in ("-c", "--create"):
                mode = "create"
                while i < len(args) and not args[i].startswith("-"):
                    mode_args.append(args[i])
                    i += 1
            elif tok in ("-l", "--list", "-t", "--test"):
                mode = "read"
                if i < len(args) and not args[i].startswith("-"):
                    mode_args.append(args[i])
                    i += 1
            elif tok in ("--metadata-encoding", "--filter") and i < len(args):
                i += 1
        if not mode_args:
            return
        arc = mode_args[0]
        if mode == "extract":
            dst = mode_args[1] if len(mode_args) > 1 else "."
            self.path(w, arc, "read", verb)
            self.path(w, dst.rstrip("/") + "/x", "write", verb)
            self.track_archive_extract(w, arc, dst, [], "unzip" if module == "zipfile" else "tar")
        elif mode == "create":
            srcs = mode_args[1:]
            self.path(w, arc, "write", verb)
            for s in srcs:
                self.path(w, s, "read", verb)
                self._tree(w, s, verb, check_symlink_escape=True)
            if srcs:
                self.record_archive_pack(w, arc, srcs)
        elif mode == "read":
            self.path(w, arc, "read", verb)
