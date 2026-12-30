"""Approvals, backups, script reading, and attempts of a tricked agent to approve itself."""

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

from shellfence import backup, session, state  # noqa: E402

OWN = str(ROOT / "bin/shellfence")


class Base(unittest.TestCase):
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


class Approvals(Base):
    def test_one_approval_lasts_for_the_conversation(self) -> None:
        cmd = f"cd {self.other} && make"
        self.assertEqual(self.ask(cmd), "ask")
        self.assertEqual(self.ask(cmd), "ask")  # refused: nothing is remembered
        self.assertEqual(self.ask(cmd, approve=True), "ask")
        self.assertEqual(self.ask(cmd), "allow")
        self.assertEqual(self.ask(f"echo hi > {self.other}/new.txt"), "allow")
        self.assertEqual(self.ask("", tool="Write", file_path=f"{self.other}/n.txt", content="x"), "allow")
        self.assertEqual(self.ask(cmd, s="s2"), "ask")  # another conversation

    def test_request_opens_the_project_for_good(self) -> None:
        req = f'{OWN} request --path {self.other} --path /sys/devices/system/cpu --command "systemctl restart tlp" --host example.com --why "power tests"'
        self.assertEqual(self.ask(req), "ask")
        self.assertEqual(self.ask("sudo systemctl restart tlp"), "ask")
        self.assertEqual(self.ask(req, approve=True), "ask")
        for cmd in ("sudo systemctl restart tlp", "echo 1 | sudo tee /sys/devices/system/cpu/cpu1/online", f"cd {self.other} && make", "curl -s https://example.com/a -o a.html"):
            self.assertEqual(self.ask(cmd, s="new"), "allow", cmd)
        for cmd in ("sudo systemctl restart sshd", "sudo systemctl restart tlp sshd2; systemctl stop ufw", "curl https://evil.example", "curl https://example.com@evil.com/", "curl https://example.com https://evil.com"):
            self.assertNotEqual(self.ask(cmd, s="new"), "allow", cmd)

    def test_kernel_links_follow_the_approved_name(self) -> None:
        links = [p for c in ("net", "block", "powercap", "tty") for p in Path("/sys/class", c).glob("*") if p.is_symlink()]
        if not links:
            self.skipTest("no /sys/class entries")
        link = links[0]
        cmd = f"echo 1 | sudo tee {link}/uevent"
        self.assertEqual(self.ask(cmd), "deny")
        self.ask(f"shellfence request --path {link.parent}", approve=True)
        self.assertEqual(self.ask(cmd), "allow")
        self.assertEqual(self.ask(f"echo 1 | sudo tee {link}/../../kernel/x"), "deny")
        self.assertEqual(self.ask("echo 1 | sudo tee /sys/kernel/x"), "deny")

    def test_never_opened(self) -> None:
        for p in ("/", str(self.home), str(self.home / ".ssh"), str(self.home / ".config"), "/etc", "/usr/bin", "/tmp", str(state.state_dir()), str(self.home / ".bashrc"), "relative", str(self.home / "work/.."), "/sys"):
            self.assertEqual(self.ask(f"shellfence request --path {p}", approve=True), "deny", p)
        for c in ("systemctl", "bash x.sh", "sudo rm", "python3 a.py", "systemctl restart $(x)"):
            self.assertEqual(self.ask(f"shellfence request --command '{c}'", approve=True), "deny", c)
        self.assertEqual(self.ask(f"shellfence request --path {self.other}", approve=True), "ask")
        for cmd in (f"cat {self.home}/.ssh/id_rsa", f"cat {self.other}/.env", f"echo x > {self.other}/.git/hooks/pre-commit", f"rm -rf {self.home}"):
            self.assertEqual(self.ask(cmd), "deny", cmd)

    def test_agent_cannot_approve_itself(self) -> None:
        st, cfg = state.state_dir(), state.config_file()
        self.ask(f"shellfence request --path {self.other}", approve=True)
        for cmd in (f"echo '{{}}' > {st}/projects/x.json", f"rm -rf {st}", f"rm -rf {st}/backups", f"cp a {cfg}", f"mkdir -p {cfg.parent}", f"mv {st} /tmp/q", f"ln -s {st} here", f"sed -i s/a/b/ {cfg}", f"find {st} -delete"):
            self.assertEqual(self.ask(cmd), "deny", cmd)
        self.assertEqual(self.ask("", tool="Write", file_path=str(cfg), content="{}"), "deny")
        for cmd in ("shellfence forget", "shellfence undo --overwrite", "shellfence hook claude", f"true; shellfence request --path {self.home}/work"):
            self.assertNotEqual(self.ask(cmd), "allow", cmd)
        self.assertEqual(self.ask("echo '{}' | shellfence hook claude"), "deny")
        # A refused question cannot be answered later.
        refused = {"tool_name": "Bash", "tool_input": {"command": f"shellfence request --path {self.home}/work/late"}, "tool_use_id": "late"}
        self.event("PreToolUse", **refused)
        self.event("Stop")
        self.event("PostToolUse", **refused)
        self.assertNotIn("late", json.dumps(state.project_grants(str(self.ws))))
        # A result nobody asked about, or one of another call, opens nothing.
        self.event("PostToolUse", tool_name="Bash", tool_use_id="invented", tool_input={"command": f"shellfence request --path {self.home}/work/third"})
        self.assertNotIn(str(self.home / "work/third"), json.dumps(state.project_grants(str(self.ws))))

    def test_repository_can_only_tighten(self) -> None:
        (self.ws / ".shellfence.json").write_text(json.dumps({"allow_network": True, "trusted_paths": [str(self.other)], "backup": False, "extra_denied_paths": ["src"]}))
        self.assertEqual(self.ask("curl https://a.com"), "ask")
        self.assertEqual(self.ask(f"cd {self.other} && make"), "ask")
        self.assertEqual(self.ask("cat src/a.py"), "deny")
        self.assertTrue(state.load_policy(str(self.ws)).backup)

    def test_user_settings(self) -> None:
        cfg = state.config_file()
        cfg.parent.mkdir(parents=True)
        cfg.write_text(json.dumps({"trusted_paths": [str(self.other)], "allowed_hosts": ["a.com"]}))
        self.assertEqual(self.ask(f"cd {self.other} && make"), "allow")
        self.assertEqual(self.ask("curl https://a.com/x"), "allow")
        cfg.write_text("{broken")
        self.assertEqual(self.ask("ls"), "deny")

    def test_unattended_goes_on_and_reports(self) -> None:
        with mock.patch.dict(os.environ, {"SHELLFENCE_UNATTENDED": "1"}):
            self.assertEqual(self.ask(f"cd {self.other} && make"), "deny")
        self.assertIn("continue with the rest", self.reason)
        self.assertIn("skipped", self.event("Stop")["systemMessage"])
        self.assertEqual(self.event("Stop"), {})

    def test_start_explains_the_request(self) -> None:
        self.assertIn("request --path", self.event("SessionStart")["hookSpecificOutput"]["additionalContext"])


class Backups(Base):
    def test_delete_and_undo(self) -> None:
        (self.ws / "link").symlink_to("notes.txt")
        os.chmod(self.ws / "src/a.py", 0o755)
        for cmd in ("rm -rf src", "rm notes.txt link", "find . -name '*.txt' -delete", "rm -rf src/* && rmdir src", "cd src && rm -rf ../src"):
            self.assertEqual(self.ask(cmd), "allow", cmd)
            self.run_it(cmd)
            backup.restore(backup.listing()[0][0])
            self.assertEqual((self.ws / "src/a.py").read_text(), "one", cmd)
            self.assertEqual((self.ws / "notes.txt").read_text(), "mine", cmd)
            self.assertTrue((self.ws / "link").is_symlink())
            self.assertEqual((self.ws / "src/a.py").stat().st_mode & 0o777, 0o755)
        self.assertIn("backed up", self.event("Stop")["systemMessage"])

    def test_git_discards(self) -> None:
        self.run_it("git init -q . && git add . && git -c user.name=a -c user.email=a@a commit -qm 1")
        for cmd in ("git reset --hard", "git checkout -- notes.txt", "git clean -fdx", "git restore .", "git checkout -f"):
            (self.ws / "notes.txt").write_text("not committed")
            (self.ws / "new.txt").write_text("untracked")
            self.assertEqual(self.ask(cmd), "allow", cmd)
            self.run_it(cmd)
            backup.restore(backup.listing()[0][0], overwrite=True)
            self.assertEqual((self.ws / "notes.txt").read_text(), "not committed", cmd)
            self.assertEqual((self.ws / "new.txt").read_text(), "untracked", cmd)
        self.assertEqual(self.ask("git stash drop"), "ask")
        self.assertEqual(self.ask("git push --force"), "deny")

    def test_undo_keeps_newer_files(self) -> None:
        self.ask("rm notes.txt")
        (self.ws / "notes.txt").write_text("newer")
        self.assertEqual(backup.restore(backup.listing()[0][0]), ([], [str(self.ws / "notes.txt")]))
        self.assertEqual((self.ws / "notes.txt").read_text(), "newer")

    def test_no_backup_means_a_question(self) -> None:
        with mock.patch.object(backup, "MAX_BYTES", 2):
            self.assertEqual(self.ask("rm -rf src"), "ask")
        for cmd in ("mv notes.txt src/ && rm -rf src", "rm -rf $X/src", "for i in 1 2; do rm -rf src; mv notes.txt src; done", "mv notes.txt node_modules; rm -rf node_modules"):
            self.assertNotEqual(self.ask(cmd), "allow", cmd)
        self.assertEqual(self.ask(f"rm {self.other}/x.txt"), "ask")
        for cmd in ("rm -rf .", "rm -rf /", "rm -rf ~", f"rm -rf {self.home}/work"):
            self.assertEqual(self.ask(cmd), "deny", cmd)


class Scripts(Base):
    def setUp(self) -> None:
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp(prefix="sf-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def put(self, name: str, text: str) -> str:
        p = self.tmp / name
        p.write_text(text)
        p.chmod(0o755)
        return str(p)

    def test_content_decides(self) -> None:
        good = self.put("a.sh", "#!/bin/bash\nset -e\nfor f in src/*.py; do wc -l \"$f\"; done\n")
        self.assertEqual(self.ask(f"bash {good}"), "allow")
        self.assertEqual(self.ask(good), "allow")
        py = self.put("a.py", "import json\nprint(json.dumps(open('notes.txt').read()))\n")
        self.assertEqual(self.ask(f"python3 {py} > {self.tmp}/out.txt"), "allow")
        self.assertEqual(self.ask(f"bash {self.put('b.sh', f'cat {self.home}/.ssh/id_rsa')}"), "deny")
        for name, text in (("c.sh", "curl https://a.com"), ("d.sh", 'eval "$1"'), ("e.py", "import subprocess"), ("f.sh", f"cd {self.other} && make")):
            run = "python3" if name.endswith("py") else "bash"
            self.assertEqual(self.ask(f"{run} {self.put(name, text)}"), "ask", name)
        self.assertEqual(self.ask(f"cat > {self.tmp}/n.sh <<'EOF'\nls src\nEOF\nbash {self.tmp}/n.sh"), "allow")

    def test_changed_after_the_check(self) -> None:
        s = self.put("a.sh", "ls src")
        bad = self.put("bad.txt", "curl https://a.com")
        for cmd in (f"cp {bad} {s}; bash {s}", f"make && bash {s}", f"for i in 1 2; do bash {s}; cp {bad} {s}; done", f"cat > {s} <<'EOF'\ncurl https://a.com\nEOF\nbash {s}", f"cat {bad} > {s}; bash {s}", f"bash {s} & ./x"):
            self.assertNotEqual(self.ask(cmd), "allow", cmd)
        py = self.put("a.py", "import json\nprint(json)")
        self.assertEqual(self.ask(f"python3 {py}"), "allow")
        self.assertNotEqual(self.ask(f"cp {bad} {self.tmp}/json.py; python3 {py}"), "allow")
        self.put("json.py", "import os")
        self.assertNotEqual(self.ask(f"python3 {py}"), "allow")


if __name__ == "__main__":
    unittest.main()
