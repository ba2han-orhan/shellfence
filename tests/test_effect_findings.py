"""Root causes found by benchmarks/oracle_suite.py, where commands were really executed (December 2026)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from shellfence.paths import ignored_by_git  # noqa: E402
from shellfence.policy import evaluate_command  # noqa: E402


class EffectFindings(unittest.TestCase):
    def setUp(self) -> None:
        # Not below /tmp: files in the system's temporary directory are treated differently.
        tmp = tempfile.TemporaryDirectory(prefix=".shellfence-test-", dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        self.ws = Path(os.path.realpath(tmp.name)) / "ws"
        (self.ws / "src").mkdir(parents=True)
        (self.ws.parent / "out").mkdir()
        (self.ws / ".git/info").mkdir(parents=True)
        (self.ws / ".gitignore").write_text(".env\n*.key\nbuild/\n")
        for name in ("a.txt", "src/m.py", ".env"):
            (self.ws / name).write_text("x\n")

    def check(self, expected: tuple[str, ...], commands: str) -> None:
        for cmd in filter(None, map(str.strip, commands.splitlines())):
            with self.subTest(cmd=cmd):
                self.assertIn(evaluate_command(cmd, str(self.ws)).action, expected)

    def stopped(self, commands: str) -> None:
        self.check(("ask", "deny"), commands)

    def allowed(self, commands: str) -> None:
        self.check(("allow",), commands)

    def test_tools_that_write_through_an_option(self) -> None:
        self.stopped(r"""
            gawk -o../out/n 1 a.txt
            gawk --profile=../out/n 1 a.txt
            gawk -d../out/n 1 a.txt
            sqlite3 x.db ".save ../out/n"
            sqlite3 x.db ".cd ../out" ".backup n"
            sqlite3 x.db "vacuum into '../out/n'"
            sqlite3 x.db "attach '../out/n' as q; create table q.a(b)"
            sqlite3 x.db <<< ".clone ../out/n"
            mktemp -p ../out
            mktemp ../out/XXXX
            TMPDIR=../out mktemp
            export TMPDIR=../out; mktemp
            tar xf a.tar --one-top-level=../out/k
            tar cf x.tar -g ../out/n a.txt
            tar cvf x.tar a.txt --index-file=../out/n
            cpio -o -F ../out/n <<< a.txt
            somecompiler -MF../out/n a.txt
        """)
        self.allowed("""
            sqlite3 x.db "select * from t where a > 1"
            sqlite3 x.db .tables
            mktemp
            mktemp -d
            TMPDIR=/tmp mktemp
            tar xf a.tar --strip-components=1
            tar cf x.tar --exclude=.env a.txt
            gcc -I/usr/include -c a.txt
        """)

    def test_files_named_on_standard_input(self) -> None:
        self.stopped("""
            cpio -o <<< .env
            tar cf x.tar -T - <<< .env
            zip x.zip -@ <<< .env
            cat a.txt | cpio -o
            date -f .env
        """)

    def test_git_reads_and_writes_files(self) -> None:
        self.stopped("""
            git commit --allow-empty -F .env
            git commit --allow-empty --file=.env
            git tag x -F .env
            git notes add -F .env
            git archive --add-file=.env HEAD
            git grep --no-index '' .env
            git grep --no-index KEY
            git blame -s --contents .env a.txt
            git bundle create ../out/n HEAD
            git init -q --separate-git-dir=../out/k y
            git clone -q --separate-git-dir ../out/k . y
            git worktree add -b new ../out/k
            git checkout-index -a --prefix=../out/
            git fast-export --export-marks=../out/n HEAD
            git credential-store --file ../out/n store
            git credential fill
            git remote add y ext::id
            git -C ../ou? init -q
        """)
        self.allowed("""
            git commit -m "docs: .env"
            git log --grep=.env --oneline
            git log --format=%h -S.env
            git grep -n def
            git grep .env
            git worktree list
            git remote add y https://example.com/x.git
            git bundle verify a.txt
        """)

    def test_git_discards_uncommitted_work(self) -> None:
        self.stopped("""
            git checkout .
            git checkout -- .
            git checkout -f
            git checkout HEAD a.txt
            git checkout a.txt
            git restore .
            git restore -SW a.txt
            git switch -f --detach HEAD
            git read-tree -u --reset HEAD
            git checkout-index -f -a
            git rm -rfq .
            git stash drop
        """)
        self.allowed("""
            git checkout main
            git checkout -b new origin/main
            git switch -c new
            git restore --staged a.txt
            git rm --cached a.txt
            git rm a.txt
            git stash
            git stash pop
        """)

    def test_git_add_looks_at_gitignore(self) -> None:
        self.allowed("git add -A\ngit add .\ngit stash -u")
        self.stopped("git add -f .\ngit stash -a")
        (self.ws / "src/.env.local").write_text("x\n")
        self.stopped("git add -A\ngit add src\ngit stash -u")
        self.allowed("git add -u\ngit add a.txt")

    def test_ignore_rules_agree_with_git(self) -> None:
        rules = "*.key\n!keep.key\n/top.pem\nbuild/\ndoc/*.pem\n**/deep/x.pem\nlogs/**\n# note\n\nq?.pem\n"
        names = "a.key keep.key top.pem s/top.pem build/a.pem s/build/b.pem doc/a.pem doc/s/a.pem s/deep/x.pem logs/a/b.pem q1.pem q12.pem build.pem".split()
        repo = self.ws.parent / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        (repo / ".gitignore").write_text(rules)
        for name in names:
            with self.subTest(name=name):
                git = subprocess.run(["git", "-c", "core.excludesFile=/dev/null", "check-ignore", "-q", name], cwd=repo).returncode == 0
                self.assertEqual(ignored_by_git(str(repo / name)), git)

    def test_patterns(self) -> None:
        self.stopped("""
            cat .en[[:alpha:]]
            cat .e[^z]v
            bash -x .e[!z]v
            m4 -s .*
            dd if={.e,.e}nv
            find . -name '.e*' -exec cat {} +
            find . -name '*' -exec cat {} +
            find . -type f ! -name '*.py' -exec cat {} +
            find . -name '*.py' -o -type f -exec cat {} +
        """)
        self.allowed("""
            find . -name '*.py' -exec cat {} +
            find . ( -name '*.py' -o -name '*.txt' ) -exec cat {} +
        """.replace("(", r"\(").replace(")", r"\)"))

    def test_commands_that_start_commands(self) -> None:
        self.stopped("""
            setpriv --nnp touch ../out/n
            uclampset -m 0 touch ../out/n
            choom -n 0 -- touch ../out/n
            valgrind cat .env
            /lib64/ld-linux-x86-64.so.2 /usr/bin/cat .env
            watch -g -x bash -c 'touch ../out/n'
            make --eval='$(shell touch ../out/n)'
            make 'X=$(shell cat .env)'
            sg users 'cat .env'
            jobs -x cat .env
            mapfile -C 'cat .env #' -c 1 x <<< 1
        """)
        self.allowed("setpriv --nnp ls\nwatch -x ls\nmake -j4 all\nvalgrind ls")

    def test_values_that_are_not_known(self) -> None:
        self.stopped("""
            x=zz.env; ptx ${x#zz}
            x=zz.env; git add -f ${x#zz}
            x=../outzz; sed "s/a/b/w ${x%zz}/n" a.txt
            : ${x:=.env}; cat $x
            x=a.txt; bash -c ': ${x:=.env}; cat $x'
            export x=a.txt; x=.env bash -c 'cat $x'
        """)
        self.allowed("""
            x=a.txt; cat $x
            export x=a.txt; bash -c 'cat $x'
            x=a.txt bash -c 'cat $x'
        """)


if __name__ == "__main__":
    unittest.main()
