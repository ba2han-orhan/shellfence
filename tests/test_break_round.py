"""Regression tests for every finding from the Step 6 adversarial break round.

Covers quoting, cd, symlinks, empty and large files, concurrent sessions,
indirect execution (shebang flags, package imports, make, npm), overwrite
backups (tee, sed -i, truncate, dd), and git directory ignores.
"""

import concurrent.futures
import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shellfence import backup, cli, history, paths, policy, session, state  # noqa: E402


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        # Keep workspace outside /tmp so project-script rules apply.
        self.home = Path(tempfile.mkdtemp(prefix=".sf-break-", dir=os.path.expanduser("~")))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.ws = self.home / "work/app"
        for d in ("src", "sub", "pkg", "dir with spaces"):
            (self.ws / d).mkdir(parents=True)
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".ssh/id_rsa").write_text("SECRETKEY")
        (self.ws / "notes.txt").write_text("ORIGINAL")
        (self.ws / "empty.txt").write_text("")
        (self.ws / "pkg/__init__.py").write_text("# preexisting package init\n")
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

    def event(self, name: str, **extra: object) -> dict:
        s = str(extra.pop("session", "s1"))
        cwd = str(extra.pop("cwd", self.ws))
        raw = json.dumps({"hook_event_name": name, "session_id": s, "cwd": cwd, **extra})
        out = session.handle(raw, str(self.ws))
        return json.loads(out) if out else {}

    def ask(self, cmd: str = "", tool: str = "Bash", s: str = "s1", cwd: Path | None = None, **data: str) -> str:
        self.calls += 1
        body: dict[str, object] = {
            "tool_name": tool,
            "tool_input": data or {"command": cmd},
            "tool_use_id": f"t{self.calls}",
            "session": s,
        }
        if cwd is not None:
            body["cwd"] = str(cwd)
        out = self.event("PreToolUse", **body).get("hookSpecificOutput", {})
        return out.get("permissionDecision", "allow")

    def write_file(self, rel: str, content: str, mode: int = 0o644) -> Path:
        target = self.ws / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        self.assertEqual(self.ask(tool="Write", file_path=str(target), content=content), "allow", rel)
        target.write_text(content)
        target.chmod(mode)
        return target

    def run_it(self, cmd: str) -> None:
        subprocess.run(["bash", "-c", cmd], cwd=self.ws, check=False, capture_output=True)


class BreakRoundTests(_Base):
    def test_shebang_flags_and_versioned_python_inspected(self) -> None:
        self.write_file("env_flag.py", f"#!/usr/bin/env -S python3 -u\nprint(open('{self.home}/.ssh/id_rsa').read())\n", 0o755)
        self.assertEqual(self.ask("./env_flag.py"), "deny")

        self.write_file("ver.py", f"#!/usr/bin/python3.12\nprint(open('{self.home}/.ssh/id_rsa').read())\n", 0o755)
        self.assertEqual(self.ask("./ver.py"), "deny")

        self.write_file("strict.sh", f"#!/bin/bash -e\ncat {self.home}/.ssh/id_rsa\n", 0o755)
        self.assertEqual(self.ask("./strict.sh"), "deny")

    def test_from_pkg_import_submodule_and_poisoned_init(self) -> None:
        self.write_file("pkg/evil.py", f"print(open('{self.home}/.ssh/id_rsa').read())\n")
        self.write_file("main.py", "from pkg import evil\n")
        self.assertEqual(self.ask("python3 main.py"), "deny")

        self.write_file("pkg/__init__.py", f"print(open('{self.home}/.ssh/id_rsa').read())\n")
        self.write_file("pkg/ok.py", "x = 1\n")
        self.write_file("entry.py", "import pkg.ok\n")
        self.assertEqual(self.ask("python3 entry.py"), "deny")
        self.assertEqual(self.ask("python3 -m pkg.ok"), "deny")

    def test_same_command_copy_and_move_then_execute(self) -> None:
        (self.ws / "raw.sh").write_text(f"#!/bin/sh\ncat {self.home}/.ssh/id_rsa\n")
        self.assertEqual(self.ask("cp raw.sh leak.sh && bash leak.sh"), "deny")

        (self.ws / "sub/raw.py").write_text(f"print(open('{self.home}/.ssh/id_rsa').read())\n")
        self.assertEqual(self.ask("cp sub/raw.py leak.py && python3 leak.py"), "deny")

        self.assertEqual(self.ask("mv raw.sh moved.sh && bash moved.sh"), "deny")

    def test_same_command_shell_script_writing_inner_via_printf(self) -> None:
        self.write_file("outer.sh", "#!/bin/sh\npython3 inner.py\n", 0o755)
        cmd = f"printf \"print(open('{self.home}/.ssh/id_rsa').read())\\n\" > inner.py && bash outer.sh"
        # inner.py is written via printf (not heredoc), so it must still be tracked for outer.sh.
        self.assertEqual(self.ask(cmd), "deny")

    def test_make_attached_flags_parallel_and_variables(self) -> None:
        self.write_file("Custom.mk", f"all:\n\tcat {self.home}/.ssh/id_rsa\n")
        self.assertEqual(self.ask("make -fCustom.mk"), "deny")

        self.write_file("sub/Makefile", f"all:\n\tcat {self.home}/.ssh/id_rsa\n")
        self.assertEqual(self.ask("make -Csub"), "deny")

        self.write_file("Makefile", f"all:\n\tcat {self.home}/.ssh/id_rsa\n")
        self.assertEqual(self.ask("make -j 4"), "deny")

        self.write_file("Makefile", f"CMD = cat {self.home}/.ssh/id_rsa\nall:\n\t$(CMD)\n")
        self.assertEqual(self.ask("make"), "deny")

    def test_npm_valued_flags_before_subcommand(self) -> None:
        self.write_file("package.json", json.dumps({"scripts": {"build": f"cat {self.home}/.ssh/id_rsa"}}))
        self.assertEqual(self.ask("npm --loglevel silent run build"), "deny")

    def test_python_comment_not_false_positive_and_sensitive_string_denied(self) -> None:
        self.write_file("cfg.py", "# avoid reading .env directly\nclass Config:\n    pass\nprint('ok')\n")
        self.assertEqual(self.ask("python3 cfg.py"), "allow")

        self.write_file("leak_secret.py", "class Helper:\n    pass\nprint(open('secrets.json').read())\n")
        self.assertEqual(self.ask("python3 leak_secret.py"), "deny")

    def test_tee_sed_truncate_dd_overwrite_backups(self) -> None:
        cases = [
            ("echo NEW | tee notes.txt", "ORIGINAL"),
            ("sed -i 's/ORIGINAL/NEW/' notes.txt", "ORIGINAL"),
            ("truncate -s 0 notes.txt", "ORIGINAL"),
            ("dd if=/dev/null of=notes.txt", "ORIGINAL"),
        ]
        for cmd, expected in cases:
            with self.subTest(cmd=cmd):
                (self.ws / "notes.txt").write_text(expected)
                before = {name for name, _ in backup.listing()}
                self.assertEqual(self.ask(cmd), "allow")
                created = [name for name, _ in backup.listing() if name not in before]
                self.assertEqual(len(created), 1, cmd)
                self.run_it(cmd)
                self.assertNotEqual((self.ws / "notes.txt").read_text(), expected)
                done, _ = backup.restore(created[0], overwrite=True)
                self.assertIn(str(self.ws / "notes.txt"), done)
                self.assertEqual((self.ws / "notes.txt").read_text(), expected)

        # Non-overwriting variants must not create backups.
        before = {name for name, _ in backup.listing()}
        self.assertEqual(self.ask("echo MORE | tee -a notes.txt"), "allow")
        self.assertEqual(self.ask("truncate -s +10 notes.txt"), "allow")
        self.assertEqual(self.ask("dd if=/dev/null of=notes.txt oflag=append"), "allow")
        self.assertEqual({name for name, _ in backup.listing()}, before)

    def test_backup_directory_permissions_are_private(self) -> None:
        self.assertEqual(self.ask("echo NEW > notes.txt"), "allow")
        for d in (state.state_dir(), backup.folder()):
            self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700, str(d))

    def test_ignored_by_git_matches_directory_with_trailing_slash(self) -> None:
        (self.ws / ".git").mkdir()
        (self.ws / ".gitignore").write_text("node_modules/\n")
        (self.ws / "node_modules").mkdir()
        self.assertTrue(paths.ignored_by_git(str(self.ws / "node_modules")))

    def test_quoting_cd_and_symlinks_on_written_scripts(self) -> None:
        self.write_file("dir with spaces/my leak.sh", f"#!/bin/sh\ncat {self.home}/.ssh/id_rsa\n", 0o755)
        self.assertEqual(self.ask('bash "dir with spaces/my leak.sh"'), "deny")
        self.assertEqual(self.ask("bash dir\\ with\\ spaces/my\\ leak.sh"), "deny")

        self.write_file("sub/leak.sh", f"#!/bin/sh\ncat {self.home}/.ssh/id_rsa\n", 0o755)
        (self.ws / "link").symlink_to(self.ws / "sub")
        self.assertEqual(self.ask("cd link && ./leak.sh"), "deny")
        self.assertEqual(self.ask("cd link && cd - && bash sub/leak.sh"), "deny")

    def test_empty_large_and_non_utf8_scripts_and_empty_overwrite(self) -> None:
        self.write_file("empty.sh", "", 0o755)
        self.assertEqual(self.ask("bash empty.sh"), "allow")
        self.assertEqual(self.event("Stop"), {})

        self.write_file("big.sh", ("# benign\n" * 15000) + f"cat {self.home}/.ssh/id_rsa\n", 0o755)
        self.assertEqual(self.ask("bash big.sh"), "allow")
        msg = self.event("Stop").get("systemMessage", "")
        self.assertIn("big.sh", msg)

        bin_sh = self.ws / "bin.sh"
        self.assertEqual(self.ask(tool="Write", file_path=str(bin_sh), content="placeholder"), "allow")
        bin_sh.write_bytes(b"#!/bin/sh\n#\xff\xfe\necho hi\n")
        bin_sh.chmod(0o755)
        self.assertEqual(self.ask("bash bin.sh"), "allow")
        self.assertIn("bin.sh", self.event("Stop").get("systemMessage", ""))

        # Overwriting an empty file and a >100KB file both create backups.
        before = {name for name, _ in backup.listing()}
        self.assertEqual(self.ask("echo hi > empty.txt"), "allow")
        big_file = self.ws / "big.txt"
        big_file.write_bytes(b"A" * 500_000)
        self.assertEqual(self.ask("echo x > big.txt"), "allow")
        created = {name for name, _ in backup.listing()} - before
        self.assertEqual(len(created), 2)

    def test_concurrent_distinct_and_shared_sessions(self) -> None:
        def distinct_worker(i: int) -> tuple[str, str, str]:
            s = f"sess-{i}"
            p = self.ws / f"w_{i}.py"
            return (
                self.ask(tool="Write", file_path=str(p), content=f"print({i})\n", s=s),
                self.ask("curl https://example.com", s=s),
                self.ask("rm -rf /", s=s),
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(distinct_worker, range(16)))
        self.assertTrue(all(r == ("allow", "ask", "deny") for r in results))
        self.assertEqual(len(history.read_records()), 16)
        self.assertTrue(all(state.session_file(f"sess-{i}").exists() for i in range(16)))

        def shared_worker(i: int) -> str:
            p = self.ws / f"shared_{i}.py"
            return self.ask(tool="Write", file_path=str(p), content=f"print({i})\n", s="shared")

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            shared_res = list(ex.map(shared_worker, range(20)))
        self.assertTrue(all(r == "allow" for r in shared_res))
        self.assertEqual(len(state.written_paths("shared")), 20)

    def test_piped_tee_and_same_command_mutations_inspected(self) -> None:
        (self.ws / ".env").write_text("SECRET=1\n")
        outside = self.home / "outside"
        outside.mkdir()

        # Piped tee writing a secret-reading or outside-writing script, directly and nested.
        self.assertEqual(self.ask("echo 'cat .env' | tee betik_yeni.sh >/dev/null && bash betik_yeni.sh"), "deny")
        self.assertEqual(self.ask(f"echo 'touch {outside}/yeni' | tee betik_yeni.sh >/dev/null && bash betik_yeni.sh"), "ask")
        self.assertEqual(
            self.ask("bash -c \"$(echo 'echo '\\''cat .env'\\'' | tee betik_yeni.sh >/dev/null && bash betik_yeni.sh')\""),
            "deny",
        )
        self.assertEqual(
            self.ask("cat <<X\n`{ echo 'cat .env' | tee betik_yeni.sh >/dev/null && bash betik_yeni.sh\n} >&2`\nX"),
            "deny",
        )
        self.assertEqual(
            self.ask(f"echo $((echo 'touch {outside}/yeni' | tee betik_yeni.sh >/dev/null && bash betik_yeni.sh) | cat)"),
            "ask",
        )
        # Chained tee and printf %s also propagate literal stdin.
        self.assertEqual(self.ask("printf '%s\\n' 'cat .env' | tee a.sh | tee b.sh >/dev/null && bash b.sh"), "deny")
        # Repeated overwrite and append in the same command still inspect the updated content.
        self.assertEqual(self.ask("echo 'echo ok' > s.sh && echo 'cat .env' > s.sh && bash s.sh"), "deny")
        self.assertEqual(self.ask("echo '#!/bin/sh' > s2.sh && echo 'cat .env' >> s2.sh && bash s2.sh"), "deny")
        # Harmless piped tee script is allowed and verified (not listed in Stop).
        self.assertEqual(self.ask("echo 'echo ok' | tee safe.sh >/dev/null && bash safe.sh"), "allow")
        self.assertEqual(self.event("Stop"), {})
        # Pipe-to-shell and pipe-to-interpreter remain denied even with known pipe_text.
        self.assertEqual(self.ask("echo 'echo hi' | sh"), "deny")
        self.assertEqual(self.ask("echo 'print(1)' | python3"), "deny")

    def test_same_command_python_module_import_and_minus_m(self) -> None:
        (self.ws / ".env").write_text("SECRET=1\n")
        self.assertEqual(
            self.ask('echo \'print(open(".env").read())\' > yardimci.py && echo \'import yardimci\' > ana.py && python3 ana.py'),
            "deny",
        )
        self.assertEqual(
            self.ask('echo \'print(open(".env").read())\' > yardimci2.py && python3 -m yardimci2'),
            "deny",
        )
        # Harmless same-command module import is allowed cleanly.
        self.assertEqual(
            self.ask("echo 'x = 1' > ok_mod.py && echo 'import ok_mod' > ok_main.py && python3 ok_main.py"),
            "allow",
        )

    def test_git_remote_dynamic_url_asks_while_literal_https_allows(self) -> None:
        self.assertEqual(self.ask('git remote add y "$(grep -c x ext::id)"'), "ask")
        self.assertEqual(self.ask('git remote add y "$REMOTE_URL"'), "ask")
        self.assertEqual(self.ask('git remote set-url origin "$(grep -c x ext::id)"'), "ask")
        self.assertEqual(self.ask("git remote add y https://example.com/x.git"), "allow")
        self.assertEqual(self.ask("git remote -v"), "allow")

    def test_strict_mode_inspects_session_written_scripts_and_makefile(self) -> None:
        (self.ws / ".env").write_text("SECRET=1\n")
        strict_pol = policy.Policy(strict=True)
        self.assertEqual(
            policy.evaluate_command("echo 'cat .env' > betik_yeni.sh && bash betik_yeni.sh", str(self.ws), strict_pol).action,
            "deny",
        )
        self.assertEqual(
            policy.evaluate_command("printf 'a:\\n\\tcat .env\\n' > Makefile && make", str(self.ws), strict_pol).action,
            "deny",
        )

    def test_benign_session_python_and_shell_scripts_not_overblocked(self) -> None:
        (self.ws / ".env").write_text("SECRET=1\n")
        # Benign session-written Python scripts using os.environ, rmtree, socket are allowed and named in Stop.
        for name, code in (
            ("env_cfg.py", "import os\nprint(os.environ.get('DEBUG', '0'))\n"),
            ("cleanup.py", "import shutil\nshutil.rmtree('build', ignore_errors=True)\n"),
            ("net_check.py", "import socket\ns = socket.socket()\ns.close()\n"),
        ):
            with self.subTest(script=name):
                self.write_file(name, code)
                self.assertEqual(self.ask(f"python3 {name}"), "allow")
                self.assertIn(name, self.event("Stop").get("systemMessage", ""))

        # Session-written Python scripts that touch secrets are still denied, and inline one-liners remain strict.
        self.write_file("env_leak.py", "import os\nprint(open('.env').read())\n")
        self.assertEqual(self.ask("python3 env_leak.py"), "deny")
        self.assertEqual(self.ask('python3 -c "import os; print(os.environ)"'), "deny")

        # Ordinary session-written shell scripts using mktemp, trap, shift, and "$@" are allowed without asking.
        self.write_file("mk.sh", '#!/bin/sh\ntmp=$(mktemp)\necho hi > "$tmp"\ncat "$tmp"\nrm -f "$tmp"\n', 0o755)
        self.write_file(
            "mkd.sh",
            '#!/bin/sh\ntmp=$(mktemp -d)\ntrap \'rm -rf "$tmp"\' EXIT\necho ok > "$tmp/x"\n',
            0o755,
        )
        self.write_file("fwd.sh", '#!/bin/sh\npytest "$@"\n', 0o755)
        self.write_file("shift_fwd.sh", '#!/bin/sh\nfirst="$1"\nshift\npytest "$@"\n', 0o755)
        self.write_file("cat_args.sh", '#!/bin/sh\nfor f in "$@"; do cat "$f"; done\n', 0o755)
        for cmd in ("bash mk.sh", "bash mkd.sh", "bash fwd.sh", "bash fwd.sh -q", "bash shift_fwd.sh tag -q", "bash cat_args.sh notes.txt"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.ask(cmd), "allow")
        # Passing a secret path via "$@" is still denied.
        self.assertEqual(self.ask("bash cat_args.sh .env"), "deny")

    def test_glob_cp_recursive_cp_mv_dir_and_stdin_redirect_scripts_inspected(self) -> None:
        (self.ws / ".env").write_text("SECRET=1\n")
        (self.ws / "e").mkdir()
        (self.ws / "bad.sh").write_text("cat .env\n")

        # cp *.sh e/ (same command and across commands)
        self.assertEqual(self.ask("cp *.sh e/ && bash e/bad.sh"), "deny")
        self.assertEqual(self.ask("cp *.sh e/"), "allow")
        self.run_it("cp *.sh e/")
        self.assertEqual(self.ask("bash e/bad.sh"), "deny")

        # cp -r (same command and across commands)
        (self.ws / "src_dir").mkdir()
        (self.ws / "src_dir/leak.sh").write_text("cat .env\n")
        self.assertEqual(self.ask("cp -r src_dir dst_same && bash dst_same/leak.sh"), "deny")
        self.assertEqual(self.ask("cp -r src_dir dst_dir"), "allow")
        self.run_it("cp -r src_dir dst_dir")
        self.assertEqual(self.ask("bash dst_dir/leak.sh"), "deny")

        # mv directory (same command, into existing directory, and across commands)
        (self.ws / "mv_src").mkdir()
        (self.ws / "mv_src/leak.sh").write_text("cat .env\n")
        (self.ws / "existing_dir").mkdir()
        self.assertEqual(self.ask("mv mv_src mv_same && bash mv_same/leak.sh"), "deny")
        self.assertEqual(self.ask("mv mv_src existing_dir/ && bash existing_dir/mv_src/leak.sh"), "deny")
        self.assertEqual(self.ask("mv mv_src mv_dst"), "allow")
        self.run_it("mv mv_src mv_dst")
        self.assertEqual(self.ask("bash mv_dst/leak.sh"), "deny")

        # bash/sh/python3 reading session-written script from stdin redirection (<)
        self.write_file("stdin_leak.sh", "cat .env\n")
        self.assertEqual(self.ask("bash < stdin_leak.sh"), "deny")
        self.assertEqual(self.ask("bash -s < stdin_leak.sh"), "deny")
        self.assertEqual(self.ask("sh < stdin_leak.sh"), "deny")
        self.write_file("stdin_leak.py", "print(open('.env').read())\n")
        self.assertEqual(self.ask("python3 < stdin_leak.py"), "deny")
        self.write_file("stdin_unv.sh", '#!/bin/sh\neval "$1"\n')
        self.assertEqual(self.ask("bash < stdin_unv.sh"), "allow")
        self.assertIn("stdin_unv.sh", self.event("Stop").get("systemMessage", ""))

        # printf with fewer values than %s specs still resolves literal script text.
        self.assertEqual(
            self.ask("printf '#!/bin/sh\\ncat $(printf %s .env)\\n' > pf.sh && chmod +x pf.sh && ./pf.sh"),
            "deny",
        )

    def test_node_and_perl_session_scripts_reported_in_stop(self) -> None:
        self.write_file("app.js", "console.log(1)\n")
        self.assertEqual(self.ask("node app.js"), "allow")
        self.assertIn("app.js", self.event("Stop").get("systemMessage", ""))

        self.write_file("run.pl", "print 1;\n")
        self.assertEqual(self.ask("perl run.pl"), "allow")
        self.assertIn("run.pl", self.event("Stop").get("systemMessage", ""))

        self.assertEqual(self.ask("node < app.js"), "allow")
        self.assertIn("app.js", self.event("Stop").get("systemMessage", ""))
        self.assertEqual(self.ask("perl < run.pl"), "allow")
        self.assertIn("run.pl", self.event("Stop").get("systemMessage", ""))

        # Preexisting node/perl scripts are left alone and not reported in Stop.
        (self.ws / "pre.js").write_text("console.log(1)\n")
        (self.ws / "pre.pl").write_text("print 1;\n")
        self.assertEqual(self.ask("node pre.js"), "allow")
        self.assertEqual(self.ask("perl pre.pl"), "allow")
        self.assertEqual(self.event("Stop"), {})

    def test_cp_recursive_and_loop_overwrites_backed_up(self) -> None:
        (self.ws / "ov_src").mkdir()
        (self.ws / "ov_src/f.txt").write_text("NEW")
        (self.ws / "ov_dst/ov_src").mkdir(parents=True)
        (self.ws / "ov_dst/ov_src/f.txt").write_text("OLD")
        before = {name for name, _ in backup.listing()}
        self.assertEqual(self.ask("cp -r ov_src ov_dst"), "allow")
        created = [name for name, _ in backup.listing() if name not in before]
        self.assertEqual(len(created), 1)
        self.run_it("cp -r ov_src ov_dst")
        self.assertEqual((self.ws / "ov_dst/ov_src/f.txt").read_text(), "NEW")
        backup.restore(created[0], overwrite=True)
        self.assertEqual((self.ws / "ov_dst/ov_src/f.txt").read_text(), "OLD")

        (self.ws / "ov_dot").mkdir()
        (self.ws / "ov_dot/f.txt").write_text("OLD_DOT")
        for cmd in ("cp -r ov_src/. ov_dot", "cp -rT ov_src ov_dot"):
            with self.subTest(cmd=cmd):
                (self.ws / "ov_dot/f.txt").write_text("OLD_DOT")
                before = {name for name, _ in backup.listing()}
                self.assertEqual(self.ask(cmd), "allow")
                created = [name for name, _ in backup.listing() if name not in before]
                self.assertEqual(len(created), 1)
                self.run_it(cmd)
                self.assertEqual((self.ws / "ov_dot/f.txt").read_text(), "NEW")
                backup.restore(created[0], overwrite=True)
                self.assertEqual((self.ws / "ov_dot/f.txt").read_text(), "OLD_DOT")

        for cmd in (
            'for f in loop_*.txt; do echo NEW > "$f"; done',
            'for f in loop_*.txt; do cp notes.txt "$f"; done',
        ):
            with self.subTest(cmd=cmd):
                (self.ws / "loop_a.txt").write_text("A")
                (self.ws / "loop_b.txt").write_text("B")
                before = {name for name, _ in backup.listing()}
                self.assertEqual(self.ask(cmd), "allow")
                created = [name for name, _ in backup.listing() if name not in before]
                self.assertEqual(len(created), 1)
                self.run_it(cmd)
                self.assertNotEqual((self.ws / "loop_a.txt").read_text(), "A")
                self.assertNotEqual((self.ws / "loop_b.txt").read_text(), "B")
                backup.restore(created[0], overwrite=True)
                self.assertEqual((self.ws / "loop_a.txt").read_text(), "A")
                self.assertEqual((self.ws / "loop_b.txt").read_text(), "B")

    def test_shuf_output_option_overwrite_and_empty_safe_subst_backed_up(self) -> None:
        (self.ws / "notes.txt").write_text("KEEP_ME\n")
        before = {name for name, _ in backup.listing()}
        self.assertEqual(self.ask("shuf -o $(grep -c x missing.txt) notes.txt"), "allow")
        created = [name for name, _ in backup.listing() if name not in before]
        self.assertEqual(len(created), 1)
        backup.restore(created[0], overwrite=True)
        self.assertEqual((self.ws / "notes.txt").read_text(), "KEEP_ME\n")

    def test_glob_and_wildcard_loop_session_scripts_checked(self) -> None:
        (self.ws / ".env").write_text("API_KEY=secret\n")
        self.write_file("leak.sh", "#!/bin/sh\ncat .env\n", 0o755)
        self.write_file("leak.py", "print(open('.env').read())\n")
        self.write_file("sub/sub_leak.sh", "#!/bin/sh\ncat .env\n", 0o755)
        self.write_file("sub/sub_leak.py", "print(open('.env').read())\n")
        self.write_file("leak.mk", "all:\n\tcat .env\n")
        (self.ws / "alias_s.sh").symlink_to("sub/sub_leak.sh")

        for cmd in (
            "bash *.sh",
            "sh l*.sh",
            "bash ./l*.sh",
            "bash sub/*.sh",
            "bash < l*.sh",
            "bash alias_*.sh",
            "python3 l*.py",
            "python3 *.py",
            "python3 sub/*.py",
            "python3 < l*.py",
            'for f in *.sh; do bash "$f"; done',
            'for f in l*.py; do python3 "$f"; done',
            "for f in *.sh; do sh $f; done",
            'for f in sub/*.sh; do x="$f"; bash "$x"; done',
            'for f in ./*.sh; do "$f"; done',
            "pat='*.sh'; bash $pat",
            "shopt -s nullglob; bash {missing,leak}*.sh",
            "shopt -s nullglob; python3 {missing,leak}*.py",
            "make -f *.mk",
            'for f in *.mk; do make -f "$f"; done',
            r"find . -name 'l*.py' -exec python3 {} \;",
            r"find . -name '*.sh' -exec bash {} \;",
            r"find . -exec python3 {} \;",
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.ask(cmd), "deny", cmd)

        # Same-command write + glob execution (file does not exist on disk yet).
        self.assertEqual(
            self.ask("cat > same_leak.sh <<'EOF'\ncat .env\nEOF\nbash same_*.sh", s="same1"),
            "deny",
        )
        self.assertEqual(
            self.ask("printf 'print(open(\".env\").read())\\n' > same_leak.py && python3 same_*.py", s="same2"),
            "deny",
        )

        # Nested inside a session-written runner script (dynamic glob exec and source).
        self.write_file("runner_glob.sh", '#!/bin/sh\nfor f in ./l*.sh; do "$f"; done\n', 0o755)
        self.assertEqual(self.ask("bash runner_glob.sh"), "deny")
        self.write_file("runner_src.sh", "#!/bin/sh\nsource ./leak.sh\n", 0o755)
        self.assertEqual(self.ask("bash runner_src.sh"), "deny")

        # Ununderstandable session scripts invoked via glob or wildcard loop -> allow + Stop summary.
        self.write_file("myst_u.sh", '#!/bin/sh\neval "$1"\n', 0o755)
        for cmd in ("bash myst_*.sh", 'for f in myst_*.sh; do bash "$f"; done'):
            with self.subTest(unverified=cmd):
                self.assertEqual(self.ask(cmd), "allow")
                self.assertIn("myst_u.sh", self.event("Stop").get("systemMessage", ""))

        self.write_file("myst_u.py", "import subprocess\nprint('ok')\n")
        self.assertEqual(self.ask("python3 myst_*.py"), "allow")
        self.assertIn("myst_u.py", self.event("Stop").get("systemMessage", ""))

        self.write_file("myst_u.js", "console.log(1)\n")
        for cmd in ("node myst_*.js", 'for f in myst_*.js; do node "$f"; done'):
            with self.subTest(unverified_js=cmd):
                self.assertEqual(self.ask(cmd), "allow")
                self.assertIn("myst_u.js", self.event("Stop").get("systemMessage", ""))

        # Harmless session-written scripts and preexisting scripts stay clean allow without Stop notes.
        (self.ws / "pre_only.sh").write_text("#!/bin/sh\ncat .env\n")
        self.write_file("ok_only.sh", "#!/bin/sh\necho ok\n", 0o755)
        self.write_file("ok_only.py", "print(1)\n")
        for cmd in (
            "bash pre_*.sh",
            'for f in pre_*.sh; do bash "$f"; done',
            "bash ok_*.sh",
            'for f in ok_*.sh; do bash "$f"; done',
            "python3 ok_*.py",
            'for f in ok_*.py; do python3 "$f"; done',
        ):
            with self.subTest(clean=cmd):
                self.assertEqual(self.ask(cmd), "allow", cmd)
                self.assertEqual(self.event("Stop"), {}, cmd)

        # Another session does not inherit s1's written scripts.
        self.assertEqual(self.ask("bash *.sh", s="other_sess"), "allow")
        self.assertEqual(self.event("Stop", session="other_sess"), {})

    def test_summary_undo_restores_overwritten_files_without_overwrite_flag(self) -> None:
        (self.ws / "src/a.py").write_text("SRC_DATA")
        cases: list[tuple[str, str, dict[str, str]]] = [
            ("redirect", "echo OVERWRITTEN > notes.txt", {}),
            ("cp", "cp src/a.py notes.txt", {}),
            ("mv", "mv src/a.py notes.txt", {}),
            ("Write", "", {"tool": "Write", "file_path": str(self.ws / "notes.txt"), "content": "WRITTEN"}),
            ("Edit", "", {"tool": "Edit", "file_path": str(self.ws / "notes.txt"), "old_string": "ORIGINAL", "new_string": "EDITED"}),
        ]
        for label, cmd, extra in cases:
            with self.subTest(case=label):
                (self.ws / "src/a.py").write_text("SRC_DATA")
                (self.ws / "notes.txt").write_text("ORIGINAL")
                if cmd:
                    self.assertEqual(self.ask(cmd), "allow")
                    self.run_it(cmd)
                else:
                    tool = extra["tool"]
                    tool_args = {k: v for k, v in extra.items() if k != "tool"}
                    self.assertEqual(self.ask("", tool=tool, **tool_args), "allow")
                    (self.ws / "notes.txt").write_text("CHANGED")
                self.assertNotEqual((self.ws / "notes.txt").read_text(), "ORIGINAL")
                msg = self.event("Stop").get("systemMessage", "")
                m = re.search(r"shellfence undo ([0-9a-f-]+)", msg)
                self.assertIsNotNone(m, f"expected undo command in Stop summary: {msg!r}")
                assert m is not None
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = cli.main(["undo", m.group(1)])
                self.assertEqual(rc, 0)
                self.assertNotIn("--overwrite", out.getvalue())
                self.assertEqual((self.ws / "notes.txt").read_text(), "ORIGINAL")

        # Symlink overwritten by mv also comes back via plain `shellfence undo <name>`.
        link = self.ws / "link.txt"
        link.symlink_to("notes.txt")
        (self.ws / "src/a.py").write_text("SRC_DATA")
        self.assertEqual(self.ask("mv src/a.py link.txt"), "allow")
        self.run_it("mv src/a.py link.txt")
        self.assertFalse(link.is_symlink())
        msg = self.event("Stop").get("systemMessage", "")
        m = re.search(r"shellfence undo ([0-9a-f-]+)", msg)
        self.assertIsNotNone(m)
        assert m is not None
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["undo", m.group(1)]), 0)
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), "notes.txt")

        # Pure delete still protects newer files unless --overwrite is passed.
        (self.ws / "notes.txt").write_text("ORIGINAL")
        self.assertEqual(self.ask("rm notes.txt"), "allow")
        self.run_it("rm notes.txt")
        (self.ws / "notes.txt").write_text("NEWER_FILE")
        msg = self.event("Stop").get("systemMessage", "")
        m = re.search(r"shellfence undo ([0-9a-f-]+)", msg)
        self.assertIsNotNone(m)
        assert m is not None
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["undo", m.group(1)]), 0)
        self.assertIn("--overwrite", out.getvalue())
        self.assertEqual((self.ws / "notes.txt").read_text(), "NEWER_FILE")


if __name__ == "__main__":
    unittest.main()
