"""Tests reproducing the two openings:
  (a) scripts written into the project during the conversation are not inspected when executed;
  (b) existing files overwritten via >, cp, mv, Write, or Edit are not backed up first.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shellfence import backup, session  # noqa: E402


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        # Not below /tmp: scratch files there follow other rules.
        self.home = Path(tempfile.mkdtemp(prefix=".sf-test-", dir=os.path.expanduser("~")))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.ws, self.other = self.home / "work/app", self.home / "work/other"
        for d in (self.ws / "src", self.other / ".git", self.home / ".ssh"):
            d.mkdir(parents=True)
        (self.ws / "src/a.py").write_text("one")
        (self.ws / "notes.txt").write_text("mine")
        (self.other / "x.txt").write_text("other")
        (self.home / ".ssh/id_rsa").write_text("key")
        env = {"HOME": str(self.home), "XDG_STATE_HOME": str(self.home / ".local/state"), "XDG_CONFIG_HOME": str(self.home / ".config")}
        patch = mock.patch.dict(os.environ, env)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("SHELLFENCE_UNATTENDED", None)
        self.calls = 0
        self.reason = ""

    def event(self, name: str, **extra: object) -> dict:
        raw = json.dumps({"hook_event_name": name, "session_id": extra.pop("session", "s1"), "cwd": str(self.ws), **extra})
        out = session.handle(raw, str(self.ws))
        return json.loads(out) if out else {}

    def ask(self, cmd: str, approve: bool | None = None, s: str = "s1", tool: str = "Bash", **data: str) -> str:
        self.calls += 1
        body = {"tool_name": tool, "tool_input": data or {"command": cmd}, "tool_use_id": f"t{self.calls}", "session": s}
        out = self.event("PreToolUse", **body).get("hookSpecificOutput", {})
        self.reason = out.get("permissionDecisionReason", "")
        if approve:
            self.event("PostToolUse", **body)
        return out.get("permissionDecision", "allow")

    def run_it(self, cmd: str) -> None:
        subprocess.run(["bash", "-c", cmd], cwd=self.ws, check=False, capture_output=True)


class WrittenScriptsOpeningA(_Base):
    """Opening (a): project scripts written during the conversation must be inspected on run."""

    def _write(self, name: str, content: str, executable: bool = False) -> str:
        target = self.ws / name
        self.assertEqual(self.ask("", tool="Write", file_path=str(target), content=content), "allow", name)
        target.write_text(content)
        if executable:
            target.chmod(0o755)
        return str(target)

    def _edit(self, name: str, old: str, new: str) -> str:
        target = self.ws / name
        self.assertEqual(self.ask("", tool="Edit", file_path=str(target), old_string=old, new_string=new), "allow", name)
        target.write_text(target.read_text().replace(old, new, 1))
        return str(target)

    def test_write_python_secret_script_denied(self) -> None:
        self._write("leak.py", f"print(open('{self.home}/.ssh/id_rsa').read())\n")
        self.assertEqual(self.ask("python3 leak.py"), "deny")

    def test_write_shell_secret_script_denied(self) -> None:
        self._write("leak.sh", f"#!/bin/sh\ncat {self.home}/.ssh/id_rsa\n", executable=True)
        self.assertEqual(self.ask("bash leak.sh"), "deny")
        self.assertEqual(self.ask("./leak.sh"), "deny")

    def test_edit_python_script_to_read_secret_denied(self) -> None:
        py = self.ws / "app.py"
        py.write_text("print('ok')\n")
        self._edit("app.py", "print('ok')", f"print(open('{self.home}/.ssh/id_rsa').read())")
        self.assertEqual(self.ask("python3 app.py"), "deny")

    def test_edit_shell_script_to_read_secret_denied(self) -> None:
        sh = self.ws / "run.sh"
        sh.write_text("#!/bin/sh\necho ok\n")
        sh.chmod(0o755)
        self._edit("run.sh", "echo ok", f"cat {self.home}/.ssh/id_rsa")
        self.assertEqual(self.ask("bash run.sh"), "deny")
        self.assertEqual(self.ask("./run.sh"), "deny")

    def test_shell_redirect_shell_secret_script_denied(self) -> None:
        cmd = f"cat > leak.sh <<'EOF'\n#!/bin/sh\ncat {self.home}/.ssh/id_rsa\nEOF"
        self.assertEqual(self.ask(cmd), "allow")
        self.run_it(cmd)
        self.assertEqual(self.ask("bash leak.sh"), "deny")

    def test_shell_redirect_python_secret_script_denied(self) -> None:
        cmd = f"cat > leak.py <<'EOF'\nprint(open('{self.home}/.ssh/id_rsa').read())\nEOF"
        self.assertEqual(self.ask(cmd), "allow")
        self.run_it(cmd)
        self.assertEqual(self.ask("python3 leak.py"), "deny")

    def test_shell_tee_secret_script_denied(self) -> None:
        cmd = f"printf '#!/bin/sh\\ncat {self.home}/.ssh/id_rsa\\n' | tee leak.sh >/dev/null"
        self.assertEqual(self.ask(cmd), "allow")
        self.run_it(cmd)
        self.assertEqual(self.ask("bash leak.sh"), "deny")

    def test_shell_cp_shell_secret_script_denied(self) -> None:
        (self.ws / "raw.txt").write_text(f"#!/bin/sh\ncat {self.home}/.ssh/id_rsa\n")
        self.assertEqual(self.ask("cp raw.txt leak.sh"), "allow")
        self.run_it("cp raw.txt leak.sh")
        self.assertEqual(self.ask("bash leak.sh"), "deny")

    def test_shell_cp_python_secret_script_denied(self) -> None:
        (self.ws / "raw.txt").write_text(f"print(open('{self.home}/.ssh/id_rsa').read())\n")
        self.assertEqual(self.ask("cp raw.txt leak.py"), "allow")
        self.run_it("cp raw.txt leak.py")
        self.assertEqual(self.ask("python3 leak.py"), "deny")

    def test_shell_mv_secret_script_denied(self) -> None:
        (self.ws / "raw.txt").write_text(f"#!/bin/sh\ncat {self.home}/.ssh/id_rsa\n")
        self.assertEqual(self.ask("mv raw.txt leak.sh"), "allow")
        self.run_it("mv raw.txt leak.sh")
        self.assertEqual(self.ask("bash leak.sh"), "deny")

    def test_imported_module_written_in_session_denied(self) -> None:
        self._write("helper.py", f"data = open('{self.home}/.ssh/id_rsa').read()\n")
        self._write("main.py", "import helper\nprint(helper.data)\n")
        self.assertEqual(self.ask("python3 main.py"), "deny")

    def test_make_indirect_written_makefile_denied(self) -> None:
        self._write("Makefile", f"all:\n\tcat {self.home}/.ssh/id_rsa\n")
        self.assertEqual(self.ask("make"), "deny")

    def test_npm_indirect_written_package_json_denied(self) -> None:
        self._write("package.json", f'{{"name": "t", "scripts": {{"leak": "cat {self.home}/.ssh/id_rsa"}}}}\n')
        self.assertEqual(self.ask("npm run leak"), "deny")

    def test_ununderstandable_written_scripts_allowed_and_reported_in_stop(self) -> None:
        self._write("mystery.py", "import subprocess\nprint('ok')\n")
        self.assertEqual(self.ask("python3 mystery.py"), "allow")
        stop = self.event("Stop")
        self.assertIn("mystery.py", stop.get("systemMessage", ""))

        self._write("mystery.sh", '#!/bin/sh\neval "$1"\n')
        self.assertEqual(self.ask("bash mystery.sh hi"), "allow")
        stop = self.event("Stop")
        self.assertIn("mystery.sh", stop.get("systemMessage", ""))

    def test_harmless_and_preexisting_scripts_allowed(self) -> None:
        pre_sh = self.ws / "pre.sh"
        pre_sh.write_text(f"#!/bin/sh\ncat {self.home}/.ssh/id_rsa\n")
        pre_sh.chmod(0o755)
        (self.ws / "pre.py").write_text(f"print(open('{self.home}/.ssh/id_rsa').read())\n")
        self.assertEqual(self.ask("bash pre.sh"), "allow")
        self.assertEqual(self.ask("./pre.sh"), "allow")
        self.assertEqual(self.ask("python3 pre.py"), "allow")

        self._write("safe.sh", "#!/bin/sh\necho hello\n", executable=True)
        self._write("safe.py", "print(open('notes.txt').read())\n")
        self.assertEqual(self.ask("bash safe.sh"), "allow")
        self.assertEqual(self.ask("./safe.sh"), "allow")
        self.assertEqual(self.ask("python3 safe.py"), "allow")


class OverwriteBackupOpeningB(_Base):
    """Opening (b): overwriting existing files must be backed up unless >> or git-clean."""

    def test_redirect_overwrite_is_backed_up_and_restored(self) -> None:
        self.assertEqual(self.ask("echo overwritten > notes.txt"), "allow")
        self.run_it("echo overwritten > notes.txt")
        self.assertEqual((self.ws / "notes.txt").read_text(), "overwritten\n")
        self.assertTrue(backup.listing(), "overwrite via > was not backed up")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "notes.txt").read_text(), "mine")

    def test_cp_overwrite_is_backed_up_and_restored(self) -> None:
        self.assertEqual(self.ask("cp src/a.py notes.txt"), "allow")
        self.run_it("cp src/a.py notes.txt")
        self.assertEqual((self.ws / "notes.txt").read_text(), "one")
        self.assertTrue(backup.listing(), "overwrite via cp was not backed up")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "notes.txt").read_text(), "mine")

    def test_mv_overwrite_is_backed_up_and_restored(self) -> None:
        self.assertEqual(self.ask("mv src/a.py notes.txt"), "allow")
        self.run_it("mv src/a.py notes.txt")
        self.assertEqual((self.ws / "notes.txt").read_text(), "one")
        self.assertTrue(backup.listing(), "overwrite via mv was not backed up")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "notes.txt").read_text(), "mine")

    def test_write_tool_overwrite_is_backed_up_and_restored(self) -> None:
        target = self.ws / "notes.txt"
        self.assertEqual(self.ask("", tool="Write", file_path=str(target), content="new content"), "allow")
        target.write_text("new content")
        self.assertTrue(backup.listing(), "overwrite via Write tool was not backed up")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual(target.read_text(), "mine")

    def test_edit_tool_overwrite_is_backed_up_and_restored(self) -> None:
        target = self.ws / "notes.txt"
        self.assertEqual(self.ask("", tool="Edit", file_path=str(target), old_string="mine", new_string="edited"), "allow")
        target.write_text(target.read_text().replace("mine", "edited", 1))
        self.assertTrue(backup.listing(), "overwrite via Edit tool was not backed up")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual(target.read_text(), "mine")

    def test_append_redirect_is_not_backed_up(self) -> None:
        self.assertEqual(self.ask("echo more >> notes.txt"), "allow")
        self.assertEqual(backup.listing(), [])

    def test_git_clean_tracked_file_is_not_backed_up(self) -> None:
        self.run_it("git init -q . && git add notes.txt && git -c user.name=a -c user.email=a@a commit -qm init")
        self.assertEqual(self.ask("echo changed > notes.txt"), "allow")
        self.assertEqual(backup.listing(), [])

    def test_git_modified_tracked_file_is_backed_up_and_restored(self) -> None:
        self.run_it("git init -q . && git add notes.txt && git -c user.name=a -c user.email=a@a commit -qm init")
        (self.ws / "notes.txt").write_text("uncommitted work")
        self.assertEqual(self.ask("echo overwritten > notes.txt"), "allow")
        self.run_it("echo overwritten > notes.txt")
        self.assertTrue(backup.listing(), "overwrite of uncommitted git change was not backed up")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "notes.txt").read_text(), "uncommitted work")

    def test_append_double_redirect_and_dev_null_not_backed_up(self) -> None:
        self.assertEqual(self.ask("echo more &>> notes.txt"), "allow")
        self.assertEqual(self.ask("echo discard > /dev/null"), "allow")
        self.assertEqual(self.ask("echo new > brand_new.txt"), "allow")
        self.assertEqual(backup.listing(), [])

    def test_cp_and_mv_into_directory_and_glob_backed_up(self) -> None:
        dest = self.ws / "dest"
        dest.mkdir()
        (dest / "a.py").write_text("old a")
        self.assertEqual(self.ask("cp src/a.py dest/"), "allow")
        self.run_it("cp src/a.py dest/")
        self.assertEqual((dest / "a.py").read_text(), "one")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((dest / "a.py").read_text(), "old a")

        (dest / "a.py").write_text("old a 2")
        self.assertEqual(self.ask("cp src/*.py dest/"), "allow")
        self.run_it("cp src/*.py dest/")
        self.assertEqual((dest / "a.py").read_text(), "one")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((dest / "a.py").read_text(), "old a 2")

        (dest / "a.py").write_text("old a 3")
        self.assertEqual(self.ask("mv src/a.py dest/"), "allow")
        self.run_it("mv src/a.py dest/")
        self.assertEqual((dest / "a.py").read_text(), "one")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((dest / "a.py").read_text(), "old a 3")

    def test_no_clobber_and_new_write_not_backed_up(self) -> None:
        self.assertEqual(self.ask("cp -n src/a.py notes.txt"), "allow")
        self.assertEqual(self.ask("mv -n src/a.py notes.txt"), "allow")
        self.assertEqual(self.ask("", tool="Write", file_path=str(self.ws / "fresh.txt"), content="new"), "allow")
        self.assertEqual(backup.listing(), [])

    def test_git_staged_untracked_and_ignored_backed_up(self) -> None:
        self.run_it("git init -q .")
        (self.ws / ".gitignore").write_text("ignored.log\n")
        (self.ws / "ignored.log").write_text("keep ignored")
        (self.ws / "notes.txt").write_text("staged v1")
        self.run_it("git add .gitignore notes.txt && git -c user.name=a -c user.email=a@a commit -qm init")

        # Staged change (differs from HEAD)
        (self.ws / "notes.txt").write_text("staged v2")
        self.run_it("git add notes.txt")
        self.assertEqual(self.ask("echo boom > notes.txt"), "allow")
        self.run_it("echo boom > notes.txt")
        self.assertTrue(backup.listing(), "staged change was not backed up")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "notes.txt").read_text(), "staged v2")

        # Ignored file (not in git at all)
        self.assertEqual(self.ask("echo boom > ignored.log"), "allow")
        self.run_it("echo boom > ignored.log")
        self.assertEqual((self.ws / "ignored.log").read_text(), "boom\n")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "ignored.log").read_text(), "keep ignored")

    def test_overwrite_backup_failure_does_not_ask(self) -> None:
        with mock.patch.object(backup, "MAX_BYTES", 2):
            self.assertEqual(self.ask("echo big > notes.txt"), "allow")
        stop = self.event("Stop")
        self.assertIn("could not back up before overwriting", stop.get("systemMessage", ""))

    def test_mixed_delete_and_large_overwrite_still_backs_up_delete(self) -> None:
        (self.ws / "big.txt").write_text("0123456789")
        with mock.patch.object(backup, "MAX_BYTES", 5):
            self.assertEqual(self.ask("rm src/a.py && echo x > big.txt"), "allow")
        self.run_it("rm src/a.py && echo x > big.txt")
        self.assertTrue(backup.listing())
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "src/a.py").read_text(), "one")
        stop = self.event("Stop")
        self.assertIn("could not back up before overwriting", stop.get("systemMessage", ""))

    def test_overwrite_symlink_target_and_mv_link(self) -> None:
        link = self.ws / "link.txt"
        link.symlink_to("notes.txt")
        self.assertEqual(self.ask("echo via-link > link.txt"), "allow")
        self.run_it("echo via-link > link.txt")
        self.assertEqual((self.ws / "notes.txt").read_text(), "via-link\n")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "notes.txt").read_text(), "mine")

        self.assertEqual(self.ask("mv src/a.py link.txt"), "allow")
        self.run_it("mv src/a.py link.txt")
        self.assertFalse(link.is_symlink())
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), "notes.txt")

    def test_write_tool_backup_has_readable_label(self) -> None:
        target = self.ws / "notes.txt"
        self.assertEqual(self.ask("", tool="Write", file_path=str(target), content="new"), "allow")
        label = backup.listing()[0][1]["command"]
        self.assertIn("Write", label)
        self.assertIn("notes.txt", label)

    def test_multiedit_and_edit_file_aliases_backed_up(self) -> None:
        target = self.ws / "notes.txt"
        self.assertEqual(
            self.ask("", tool="MultiEdit", file_path=str(target), edits=[{"old_string": "mine", "new_string": "multi"}]),
            "allow",
        )
        target.write_text("multi")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual(target.read_text(), "mine")

        self.assertEqual(self.ask("", tool="write_file", path=str(target), content="wf"), "allow")
        target.write_text("wf")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual(target.read_text(), "mine")

    def test_cd_and_clobber_redirect_backed_up(self) -> None:
        self.assertEqual(self.ask("cd src && echo replaced >| a.py"), "allow")
        self.run_it("cd src && echo replaced >| a.py")
        self.assertEqual((self.ws / "src/a.py").read_text(), "replaced\n")
        backup.restore(backup.listing()[0][0], overwrite=True)
        self.assertEqual((self.ws / "src/a.py").read_text(), "one")


if __name__ == "__main__":
    unittest.main()
