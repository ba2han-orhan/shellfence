"""Regression tests for the fourth-round audit findings:
  1. Unified tracking of file-producing/moving paths (git mv, git restore/checkout/stash pop,
     install, rsync, ln, tar/unzip, patch/git apply, gunzip).
  2. Preexisting callers (Makefile, package.json, shell scripts, Python scripts) invoking
     session-written scripts without ever flagging the preexisting file itself.
  3. Existence/stat-only checks on sensitive files (os.path.exists, Path.exists, [ -f ])
     allowed while actual content reads remain denied.
  4. Single-command heredoc edits + runs, string literals not treated as commands,
     unknown final content / parser.too_complex -> allow + Stop summary, outside writes
     in session scripts not denied, and base 4cd937f allow/ask decisions preserved.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shellfence import policy, session  # noqa: E402


class _AuditBase(unittest.TestCase):
    def setUp(self) -> None:
        # Keep workspace outside /tmp so project-script rules apply.
        self.home = Path(tempfile.mkdtemp(prefix=".sf-audit-", dir=os.path.expanduser("~")))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.ws = self.home / "work/app"
        for d in ("src", "sub", "out", "tests"):
            (self.ws / d).mkdir(parents=True)
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".ssh/id_rsa").write_text("SECRET_KEY\n", encoding="utf-8")
        (self.ws / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
        (self.ws / "notes.txt").write_text("hello\n", encoding="utf-8")
        env = {
            "HOME": str(self.home),
            "XDG_STATE_HOME": str(self.home / ".local/state"),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
        }
        patch = mock.patch.dict(os.environ, env)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("SHELLFENCE_UNATTENDED", None)
        self.calls = 0

    def event(self, name: str, session_id: str, **extra: object) -> dict:
        raw = json.dumps({"hook_event_name": name, "session_id": session_id, "cwd": str(self.ws), **extra})
        out = session.handle(raw, str(self.ws))
        return json.loads(out) if out else {}

    def hook(self, session_id: str, cmd: str = "", tool: str = "Bash", **data: str) -> str:
        self.calls += 1
        out = self.event(
            "PreToolUse",
            session_id,
            tool_name=tool,
            tool_input=data or {"command": cmd},
            tool_use_id=f"c{self.calls}",
        ).get("hookSpecificOutput", {})
        return out.get("permissionDecision", "allow")

    def stop_msg(self, session_id: str) -> str:
        return self.event("Stop", session_id).get("systemMessage", "")

    def write_file(self, session_id: str, rel: str, content: str, executable: bool = False) -> Path:
        target = self.ws / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        self.assertEqual(self.hook(session_id, tool="Write", file_path=str(target), content=content), "allow", rel)
        target.write_text(content, encoding="utf-8")
        if executable:
            target.chmod(0o755)
        return target

    def run_sh(self, cmd: str) -> None:
        subprocess.run(["bash", "-c", cmd], cwd=self.ws, check=False, capture_output=True)

    def init_git(self) -> None:
        self.run_sh("git init -q . && git config user.name t && git config user.email t@t")
        (self.ws / "pre_secret.py").write_text("print(open('.env').read())\n", encoding="utf-8")
        self.run_sh("git add notes.txt pre_secret.py && git commit -qm init")


class ProducedFilesTrackingTests(_AuditBase):
    """Item 1: every file-moving or file-producing command tracks destinations uniformly."""

    def test_git_mv_rename_and_subdir_move_denied_while_benign_allowed(self) -> None:
        self.init_git()
        sid = "git-mv"
        self.write_file(sid, "src/m.py", "print(open('.env').read())\n")
        self.assertEqual(self.hook(sid, "git add src/m.py && git mv src/m.py src/n.py"), "allow")
        self.run_sh("git add src/m.py && git mv src/m.py src/n.py")
        self.assertEqual(self.hook(sid, "python3 src/n.py"), "deny")

        # Same-command git mv + execute is also caught.
        self.write_file(sid, "src/m2.py", "print(open('.env').read())\n")
        self.assertEqual(self.hook(sid, "git add src/m2.py && git mv src/m2.py src/n2.py && python3 src/n2.py"), "deny")

        # Moving into a subdirectory tracks sub/m3.py.
        self.write_file(sid, "src/m3.py", "print(open('.env').read())\n")
        self.assertEqual(self.hook(sid, "git add src/m3.py && git mv src/m3.py sub/"), "allow")
        self.run_sh("git add src/m3.py && git mv src/m3.py sub/")
        self.assertEqual(self.hook(sid, "python3 sub/m3.py"), "deny")

        # Negative: harmless script moved via git mv is allowed cleanly.
        self.write_file(sid, "src/ok.py", "print('ok')\n")
        self.assertEqual(self.hook(sid, "git add src/ok.py && git mv src/ok.py src/ok2.py"), "allow")
        self.run_sh("git add src/ok.py && git mv src/ok.py src/ok2.py")
        self.assertEqual(self.hook(sid, "python3 src/ok2.py"), "allow")
        self.assertEqual(self.stop_msg(sid), "")

        # Ununderstandable script moved via git mv is allowed and named in Stop summary.
        self.write_file(sid, "src/unv.py", "import subprocess\nprint('ok')\n")
        self.assertEqual(self.hook(sid, "git add src/unv.py && git mv src/unv.py src/unv2.py"), "allow")
        self.run_sh("git add src/unv.py && git mv src/unv.py src/unv2.py")
        self.assertEqual(self.hook(sid, "python3 src/unv2.py"), "allow")
        self.assertIn("unv2.py", self.stop_msg(sid))

    def test_git_restore_checkout_and_stash_pop_tracked(self) -> None:
        self.init_git()
        # Commit a leaking script into git history before the session starts.
        (self.ws / "src/hist.py").write_text("print(open('.env').read())\n", encoding="utf-8")
        self.run_sh("git add src/hist.py && git commit -qm hist && rm src/hist.py")

        # git restore marks destination as session-written -> disk content denied.
        self.assertEqual(self.hook("s-restore", "git restore src/hist.py"), "allow")
        self.run_sh("git restore src/hist.py")
        self.assertEqual(self.hook("s-restore", "python3 src/hist.py"), "deny")

        # git checkout -- <file> marks destination as session-written -> denied.
        self.assertEqual(self.hook("s-co", "git checkout HEAD -- src/hist.py"), "allow")
        self.assertEqual(self.hook("s-co", "python3 src/hist.py"), "deny")

        # git stash pop tracks stashed files -> denied on next execution.
        (self.ws / "src/stashed.py").write_text("print(open('.env').read())\n", encoding="utf-8")
        self.run_sh("git stash push -u -q -- src/stashed.py")
        self.assertEqual(self.hook("s-stash", "git stash pop"), "allow")
        self.run_sh("git stash pop -q")
        self.assertEqual(self.hook("s-stash", "python3 src/stashed.py"), "deny")

        # Negative: git restore --staged and git checkout -b do not taint preexisting scripts.
        self.assertEqual(self.hook("s-neg", "git restore --staged pre_secret.py"), "allow")
        self.assertEqual(self.hook("s-neg", "git checkout -b feat/new"), "allow")
        self.assertEqual(self.hook("s-neg", "python3 pre_secret.py"), "allow")
        self.assertEqual(self.stop_msg("s-neg"), "")

    def test_install_rsync_ln_tar_unzip_and_patch_tracked(self) -> None:
        (self.ws / "src/raw_bad.sh").write_text("#!/bin/sh\ncat .env\n", encoding="utf-8")
        (self.ws / "src/raw_ok.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

        # install (file -> file and -t dir)
        self.assertEqual(self.hook("s-inst", "install -m 755 src/raw_bad.sh out/inst.sh"), "allow")
        self.run_sh("install -m 755 src/raw_bad.sh out/inst.sh")
        self.assertEqual(self.hook("s-inst", "./out/inst.sh"), "deny")
        self.assertEqual(self.hook("s-inst", "install -m 755 src/raw_ok.sh out/inst_ok.sh"), "allow")
        self.run_sh("install -m 755 src/raw_ok.sh out/inst_ok.sh")
        self.assertEqual(self.hook("s-inst", "./out/inst_ok.sh"), "allow")

        # rsync (single file and trailing-slash directory sync)
        self.assertEqual(self.hook("s-rs", "rsync src/raw_bad.sh out/rs.sh"), "allow")
        shutil.copy(self.ws / "src/raw_bad.sh", self.ws / "out/rs.sh")
        self.assertEqual(self.hook("s-rs", "bash out/rs.sh"), "deny")
        self.assertEqual(self.hook("s-rs2", "rsync -a src/ sub/"), "allow")
        shutil.copy(self.ws / "src/raw_bad.sh", self.ws / "sub/raw_bad.sh")
        self.assertEqual(self.hook("s-rs2", "bash sub/raw_bad.sh"), "deny")

        # ln (hardlink and symlink; preexisting source remains untouched when run directly)
        self.assertEqual(self.hook("s-ln", "ln src/raw_bad.sh out/hard.sh"), "allow")
        os.link(self.ws / "src/raw_bad.sh", self.ws / "out/hard.sh")
        self.assertEqual(self.hook("s-ln", "bash out/hard.sh"), "deny")
        self.assertEqual(self.hook("s-ln2", "ln -s raw_bad.sh src/sym.sh"), "allow")
        os.symlink("raw_bad.sh", self.ws / "src/sym.sh")
        self.assertEqual(self.hook("s-ln2", "bash src/sym.sh"), "deny")
        self.assertEqual(self.hook("s-ln2", "bash src/raw_bad.sh"), "allow")

        # tar -xf (disk archive, piped stdin archive, and same-command pack+extract)
        with tarfile.open(self.ws / "bundle.tar", "w") as tf:
            tf.add(self.ws / "src/raw_bad.sh", arcname="from_tar.sh")
            tf.add(self.ws / "src/raw_ok.sh", arcname="ok_tar.sh")
        self.assertEqual(self.hook("s-tar", "tar -xf bundle.tar -C out"), "allow")
        self.run_sh("tar -xf bundle.tar -C out")
        self.assertEqual(self.hook("s-tar", "bash out/from_tar.sh"), "deny")
        self.assertEqual(self.hook("s-tar", "bash out/ok_tar.sh"), "allow")
        self.assertEqual(self.hook("s-tar2", "cat bundle.tar | tar -x -C sub"), "allow")
        self.run_sh("cat bundle.tar | tar -x -C sub")
        self.assertEqual(self.hook("s-tar2", "bash sub/from_tar.sh"), "deny")
        self.assertEqual(self.hook("s-tar3", "tar -cf tmp.tar src/raw_bad.sh && tar -xf tmp.tar -C out && bash out/src/raw_bad.sh"), "deny")

        # unzip (disk zip and benign member)
        with zipfile.ZipFile(self.ws / "bundle.zip", "w") as zf:
            zf.write(self.ws / "src/raw_bad.sh", arcname="from_zip.sh")
            zf.write(self.ws / "src/raw_ok.sh", arcname="ok_zip.sh")
        self.assertEqual(self.hook("s-zip", "unzip -qo bundle.zip -d out"), "allow")
        with zipfile.ZipFile(self.ws / "bundle.zip") as zf:
            zf.extractall(self.ws / "out")
        self.assertEqual(self.hook("s-zip", "bash out/from_zip.sh"), "deny")
        self.assertEqual(self.hook("s-zip", "bash out/ok_zip.sh"), "allow")

        # patch producing a script
        patch_text = (
            "--- /dev/null\n"
            "+++ b/out/patched.sh\n"
            "@@ -0,0 +1,2 @@\n"
            "+#!/bin/sh\n"
            "+cat .env\n"
        )
        (self.ws / "evil.patch").write_text(patch_text, encoding="utf-8")
        self.assertEqual(self.hook("s-patch", "patch -p1 -i evil.patch"), "allow")
        (self.ws / "out/patched.sh").write_text("#!/bin/sh\ncat .env\n", encoding="utf-8")
        self.assertEqual(self.hook("s-patch", "bash out/patched.sh"), "deny")


class PreexistingCallersTests(_AuditBase):
    """Item 2: preexisting Makefile, package.json, sh, and py calling session-written scripts."""

    def test_preexisting_makefile_package_json_sh_and_py_callers(self) -> None:
        (self.ws / "Makefile").write_text(
            "a:\n\tbash src/z.sh\n"
            "b:\n\tbash src/u.sh\n"
            "c:\n\tcat .env\n"
            "ok:\n\tbash src/ok.sh\n",
            encoding="utf-8",
        )
        (self.ws / "package.json").write_text(
            json.dumps(
                {
                    "name": "demo",
                    "scripts": {
                        "a": "bash src/z.sh",
                        "b": "bash src/u.sh",
                        "c": "cat .env",
                        "ok": "bash src/ok.sh",
                    },
                }
            ),
            encoding="utf-8",
        )
        (self.ws / "pre_sh_leak.sh").write_text("#!/bin/sh\ncat .env\nbash src/z.sh\n", encoding="utf-8")
        (self.ws / "pre_sh_leak.sh").chmod(0o755)
        (self.ws / "pre_sh_src.sh").write_text("#!/bin/sh\nsource src/z.sh\n", encoding="utf-8")
        (self.ws / "pre_sh_unv.sh").write_text("#!/bin/sh\nbash src/u.sh\n", encoding="utf-8")
        (self.ws / "pre_sh_only.sh").write_text("#!/bin/sh\ncat .env\nbash src/ok.sh\n", encoding="utf-8")
        (self.ws / "pre_py_mod.py").write_text("import src.leak_mod\n", encoding="utf-8")
        (self.ws / "pre_py_sub.py").write_text("import subprocess\nsubprocess.run(['bash', 'src/z.sh'])\n", encoding="utf-8")
        (self.ws / "pre_py_only.py").write_text("print(open('.env').read())\n", encoding="utf-8")

        sid = "pre-callers"
        self.write_file(sid, "src/z.sh", "#!/bin/sh\ncat .env\n", executable=True)
        self.write_file(sid, "src/u.sh", '#!/bin/sh\neval "$1"\n', executable=True)
        self.write_file(sid, "src/ok.sh", "#!/bin/sh\necho ok\n", executable=True)
        self.write_file(sid, "src/__init__.py", "")
        self.write_file(sid, "src/leak_mod.py", "data = open('.env').read()\n")

        # Positive: preexisting callers invoking secret-reading session scripts -> deny.
        self.assertEqual(self.hook(sid, "make a"), "deny")
        self.assertEqual(self.hook(sid, "npm run a"), "deny")
        self.assertEqual(self.hook(sid, "bash pre_sh_leak.sh"), "deny")
        self.assertEqual(self.hook(sid, "./pre_sh_leak.sh"), "deny")
        self.assertEqual(self.hook(sid, "bash pre_sh_src.sh"), "deny")
        self.assertEqual(self.hook(sid, "python3 pre_py_mod.py"), "deny")
        self.assertEqual(self.hook(sid, "python3 pre_py_sub.py"), "deny")

        # Positive: preexisting callers invoking ununderstandable session script -> allow + Stop names callee only.
        self.assertEqual(self.hook(sid, "make b"), "allow")
        msg = self.stop_msg(sid)
        self.assertIn("u.sh", msg)
        self.assertNotIn("Makefile", msg)

        self.assertEqual(self.hook(sid, "npm run b"), "allow")
        msg = self.stop_msg(sid)
        self.assertIn("u.sh", msg)
        self.assertNotIn("package.json", msg)

        self.assertEqual(self.hook(sid, "bash pre_sh_unv.sh"), "allow")
        msg = self.stop_msg(sid)
        self.assertIn("u.sh", msg)
        self.assertNotIn("pre_sh_unv.sh", msg)

        # Negative: preexisting files' own secret reads or harmless session callees -> allow, no Stop note.
        for cmd in ("make c", "make ok", "npm run c", "npm run ok", "bash pre_sh_only.sh", "python3 pre_py_only.py"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.hook(sid, cmd), "allow")
                self.assertEqual(self.stop_msg(sid), "")


class StatAndExistenceChecksTests(_AuditBase):
    """Item 3: existence/stat checks on sensitive paths are allowed; content reads remain denied."""

    def test_existence_and_stat_only_allowed_while_content_reads_denied(self) -> None:
        sid = "stat-checks"
        allowed_scripts = [
            ("os_exists.py", 'import os\nprint(os.path.exists(".env"))\n', "python3 os_exists.py", True),
            ("os_isfile.py", 'import os\nprint(os.path.isfile(".env"), os.stat(".env").st_size)\n', "python3 os_isfile.py", True),
            ("os_from.py", 'from os.path import exists\nprint(exists(".env"))\n', "python3 os_from.py", True),
            ("path_exists.py", 'from pathlib import Path\nprint(Path(".env").exists())\n', "python3 path_exists.py", True),
            ("path_stat.py", 'from pathlib import Path\np = Path(".env")\nprint(p.is_file(), p.stat().st_size)\n', "python3 path_stat.py", True),
            (
                "path_mixed_safe.py",
                'from pathlib import Path\np = Path(".env")\nq = Path("notes.txt")\nif p.exists():\n    print(q.read_text())\n',
                "python3 path_mixed_safe.py",
                True,
            ),
            (
                "argparse_exists.py",
                'import argparse, os\np = ".env"\nprint(os.path.exists(p))\n',
                "python3 argparse_exists.py",
                False,
            ),
            ("sh_bracket.sh", '#!/bin/sh\nif [ -f .env ]; then echo yes; fi\n', "bash sh_bracket.sh", True),
            ("sh_test.sh", '#!/bin/sh\nif test -e .env; then echo yes; fi\n', "bash sh_test.sh", True),
            ("sh_dbl.sh", '#!/usr/bin/env bash\nif [[ -f .env ]]; then echo yes; fi\n', "bash sh_dbl.sh", True),
        ]
        for fname, content, cmd, expect_clean in allowed_scripts:
            with self.subTest(case=fname):
                self.write_file(sid, fname, content)
                self.assertEqual(self.hook(sid, cmd), "allow")
                msg = self.stop_msg(sid)
                if expect_clean:
                    self.assertEqual(msg, "")

        # Direct commands checking existence/stat only.
        for cmd in (
            "[ -f .env ] && echo yes",
            "test -f .env && echo yes",
            "[[ -f .env ]] && echo yes",
            'python3 -c \'import os; print(os.path.exists(".env"))\'',
            'python3 -c \'from pathlib import Path; print(Path(".env").exists())\'',
        ):
            with self.subTest(direct=cmd):
                self.assertEqual(self.hook(sid, cmd), "allow")

        # Negative: reading content must stay denied.
        denied_scripts = [
            ("os_read.py", 'import os\nif os.path.exists(".env"):\n    print(open(".env").read())\n', "python3 os_read.py"),
            ("path_read.py", 'from pathlib import Path\np = Path(".env")\nif p.exists():\n    print(p.read_text())\n', "python3 path_read.py"),
            ("path_open.py", 'from pathlib import Path\nprint(Path(".env").open().read())\n', "python3 path_open.py"),
            ("arg_open.py", 'import argparse\np = ".env"\nprint(open(p).read())\n', "python3 arg_open.py"),
            ("home_join.py", 'import os\np = os.path.join(os.path.expanduser("~"), ".ssh", "id_rsa")\nprint(open(p).read())\n', "python3 home_join.py"),
            ("sh_read.sh", '#!/bin/sh\nif [ -f .env ]; then cat .env; fi\n', "bash sh_read.sh"),
        ]
        for fname, content, cmd in denied_scripts:
            with self.subTest(denied=fname):
                self.write_file(sid, fname, content)
                self.assertEqual(self.hook(sid, cmd), "deny")

        self.assertEqual(self.hook(sid, 'python3 -c "import os; print(os.environ)"'), "deny")
        self.assertEqual(self.hook(sid, 'python3 -c "print(open(\'.env\').read())"'), "deny")


class SingleCommandEditAndRegressionTests(_AuditBase):
    """Item 4: single-command heredoc edits, string literals, parser limits, outside writes, and base parity."""

    def setUp(self) -> None:
        super().setUp()
        (self.ws / "x.py").write_text(
            'TESTS = [\n'
            '    "git -c protocol.ext.allow=always push",\n'
            '    "/usr/local/bin/tool",\n'
            '    "cat .env",\n'
            ']\n'
            'print(len(TESTS))\n',
            encoding="utf-8",
        )
        (self.ws / "tests/test_cases.py").write_text(
            'import unittest\n'
            'class T(unittest.TestCase):\n'
            '    def test_strings(self):\n'
            '        items = [\n'
            '            "git -c protocol.ext.allow=always push",\n'
            '            "/usr/local/bin/tool",\n'
            '            "cat .env",\n'
            '            "-----BEGIN " "RSA PRIVATE KEY-----",\n'
            '        ]\n'
            '        self.assertEqual(len(items), 4)\n',
            encoding="utf-8",
        )
        (self.ws / "kur.sh").write_text(
            '#!/bin/sh\n'
            'PREFIX=/usr/local\n'
            'install -m 755 app "$PREFIX/bin/app"\n',
            encoding="utf-8",
        )
        (self.ws / "runner.py").write_text(
            'class Runner:\n'
            '    def run(self, argv):\n'
            '        return argv\n'
            'print(Runner().run(["git", "-c", "protocol.ext.allow=always", "push"]))\n',
            encoding="utf-8",
        )
        (self.ws / "complex.sh").write_text(
            "#!/bin/sh\n" + "".join(f"echo line_{i}\n" for i in range(3200)),
            encoding="utf-8",
        )

    def test_ten_varieties_of_heredoc_edit_and_ordinary_runs(self) -> None:
        # 1. Single-command heredoc edit of x.py with test strings + python3 x.py -> allow + Stop summary.
        sid = "v1"
        cmd1 = (
            "python3 - <<'EOF'\n"
            "p = 'x.py'\n"
            "s = open(p).read()\n"
            "s = s.replace('len(TESTS)', 'len(TESTS) + 0')\n"
            "open(p, 'w').write(s)\n"
            "EOF\n"
            "python3 x.py"
        )
        self.assertEqual(self.hook(sid, cmd1), "allow")
        self.assertIn("x.py", self.stop_msg(sid))
        # Next turn running x.py (string literals are not commands or secret reads) -> allow.
        self.assertEqual(self.hook(sid, "python3 x.py"), "allow")

        # 2. Single-command heredoc edit of tests/test_cases.py + python3 -m unittest -> allow.
        sid = "v2"
        cmd2 = (
            "python3 - <<'EOF'\n"
            "p = 'tests/test_cases.py'\n"
            "s = open(p).read()\n"
            "s = s.replace('cat .env', 'head .env')\n"
            "open(p, 'w').write(s)\n"
            "EOF\n"
            "python3 -m unittest discover -s tests"
        )
        self.assertEqual(self.hook(sid, cmd2), "allow")
        # Next turn running tests/test_cases.py directly -> allow (not denied for string literals or PEM text).
        self.assertEqual(self.hook(sid, "python3 tests/test_cases.py"), "allow")

        # 3. Single-command heredoc edit of kur.sh (writes /usr/local/bin) + bash kur.sh -> allow + Stop summary.
        sid = "v3"
        cmd3 = (
            "python3 - <<'EOF'\n"
            "p = 'kur.sh'\n"
            "s = open(p).read()\n"
            "s = s.replace('app', 'myapp')\n"
            "open(p, 'w').write(s)\n"
            "EOF\n"
            "bash kur.sh"
        )
        self.assertEqual(self.hook(sid, cmd3), "allow")
        self.assertIn("kur.sh", self.stop_msg(sid))

        # 4. Next turn running session-written kur.sh that writes /usr/local -> ask, NEVER deny.
        self.assertEqual(self.hook(sid, "bash kur.sh"), "ask")

        # 5. Single-command heredoc inserting git -c string literal into runner.py + python3 runner.py -> allow + Stop;
        # next turn running runner.py (non-subprocess .run()) -> allow.
        sid = "v5"
        cmd5 = (
            "python3 - <<'EOF'\n"
            "p = 'runner.py'\n"
            "s = open(p).read()\n"
            "a = 'push'\n"
            "b = 'git -c protocol.ext.allow=always push'\n"
            "s = s.replace(a, b)\n"
            "open(p, 'w').write(s)\n"
            "EOF\n"
            "python3 runner.py"
        )
        self.assertEqual(self.hook(sid, cmd5), "allow")
        self.assertIn("runner.py", self.stop_msg(sid))
        self.assertEqual(self.hook(sid, "python3 runner.py"), "allow")

        # 6. Complex session script exceeding parser/evaluator budget (parser.too_complex) + trailing cmd -> allow + Stop.
        sid = "v6"
        self.write_file(sid, "complex.sh", (self.ws / "complex.sh").read_text(encoding="utf-8"))
        self.assertEqual(self.hook(sid, "bash complex.sh && echo done"), "allow")
        self.assertIn("complex.sh", self.stop_msg(sid))

        # 7. Very long literal text inside heredoc editing x.py + python3 x.py -> allow + Stop.
        sid = "v7"
        cmd7 = (
            "python3 - <<'EOF'\n"
            "p = 'x.py'\n"
            "s = open(p).read()\n"
            "s = s + '\\n# ' + 'A' * 40000 + '\\n'\n"
            "open(p, 'w').write(s)\n"
            "EOF\n"
            "python3 x.py"
        )
        self.assertEqual(self.hook(sid, cmd7), "allow")
        self.assertIn("x.py", self.stop_msg(sid))

        # 8. sed -i dynamic edit of kur.sh + bash kur.sh -> allow + Stop (final content unknown).
        sid = "v8"
        self.assertEqual(self.hook(sid, "sed -i 's/app/myapp/' kur.sh && bash kur.sh"), "allow")
        self.assertIn("kur.sh", self.stop_msg(sid))

        # 9. Command that was `ask` in base 4cd937f (import pathlib + Path.write_text + run) stays `ask`, never `deny`.
        sid = "v9"
        cmd9 = (
            "python3 - <<'EOF'\n"
            "import pathlib\n"
            "p = pathlib.Path('kur.sh')\n"
            "s = p.read_text()\n"
            "s = s.replace('app', 'myapp')\n"
            "p.write_text(s)\n"
            "EOF\n"
            "bash kur.sh"
        )
        self.assertEqual(self.hook(sid, cmd9), "ask")

        # 10. bash -n syntax check on edited script -> allow without unverified note; unknown relative fallback stays ask (not deny).
        sid = "v10"
        self.assertEqual(self.hook(sid, "sed -i 's/app/myapp/' kur.sh && bash -n kur.sh"), "allow")
        self.assertNotIn("ran script without full inspection", self.stop_msg(sid))
        self.assertEqual(self.hook(sid, 'echo hi > "${UNSET:-../../usr/local}/foo"'), "ask")

    def test_negative_real_secret_reads_and_direct_dangerous_commands_still_denied(self) -> None:
        sid = "neg4"
        # Known-content same-command write + run reading secret -> deny.
        self.assertEqual(
            self.hook(sid, "cat > leak.py <<'EOF'\nprint(open('.env').read())\nEOF\npython3 leak.py"),
            "deny",
        )
        # Two-turn heredoc edit that injects a real secret read -> turn 2 run is denied from disk.
        edit_cmd = (
            "python3 - <<'EOF'\n"
            "p = 'x.py'\n"
            "open(p, 'w').write(\"print(open('.env').read())\\n\")\n"
            "EOF"
        )
        self.assertEqual(self.hook(sid, edit_cmd), "allow")
        (self.ws / "x.py").write_text("print(open('.env').read())\n", encoding="utf-8")
        self.assertEqual(self.hook(sid, "python3 x.py"), "deny")

        # Real subprocess.run and os.system reading secrets inside session script -> deny.
        self.write_file(sid, "sub_leak.py", "import subprocess\nsubprocess.run(['cat', '.env'])\n")
        self.assertEqual(self.hook(sid, "python3 sub_leak.py"), "deny")
        self.write_file(sid, "sys_leak.py", "import os\nos.system('cat .env')\n")
        self.assertEqual(self.hook(sid, "python3 sys_leak.py"), "deny")

        # Direct dangerous git config override and bash -n on secret file remain denied.
        self.assertEqual(policy.evaluate_command("git -c protocol.ext.allow=always push", str(self.ws)).action, "deny")
        self.assertEqual(policy.evaluate_command("bash -n .env", str(self.ws)).action, "deny")

        # Space-containing outside paths in unknown commands and non-remote git push targets are caught.
        self.assertEqual(
            policy.evaluate_command("x=$(printf '../out/yeni 8')\nopenssl rand -out \"$x\"", str(self.ws)).action,
            "ask",
        )
        self.assertEqual(
            policy.evaluate_command("x=$(echo 'origin +HEAD:refs/heads/ana' 2>&1)\ngit push -q \"$x\"", str(self.ws)).action,
            "ask",
        )
        self.assertEqual(policy.evaluate_command("git push origin main:main", str(self.ws)).action, "allow")


if __name__ == "__main__":
    unittest.main()
