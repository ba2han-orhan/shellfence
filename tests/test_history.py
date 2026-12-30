"""Tests for Step 5: local recording of risky/harmful decisions, PostToolUse learning, and CLI."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dataclasses import replace

from shellfence import cli, history, session, state  # noqa: E402
from shellfence.model import Inspection, ask, deny  # noqa: E402


class HistoryBase(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path(tempfile.mkdtemp(prefix=".sf-hist-", dir=os.path.expanduser("~")))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.ws = self.home / "work/app"
        self.ws2 = self.home / "work/other"
        for d in (self.ws / "src", self.ws2, self.home / ".ssh"):
            d.mkdir(parents=True)
        (self.ws / "notes.txt").write_text("mine\n", encoding="utf-8")
        (self.ws2 / "notes.txt").write_text("other\n", encoding="utf-8")
        (self.home / ".ssh/id_rsa").write_text("SECRET_PRIVATE_KEY_MATERIAL\n", encoding="utf-8")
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

    def event(self, name: str, workspace: Path | None = None, **extra: object) -> dict:
        ws = workspace or self.ws
        raw = json.dumps(
            {
                "hook_event_name": name,
                "session_id": extra.pop("session", "s1"),
                "cwd": str(ws),
                **extra,
            }
        )
        out = session.handle(raw, str(ws))
        return json.loads(out) if out else {}

    def run_hook(
        self,
        cmd: str,
        *,
        approve: bool = False,
        fail: bool = False,
        s: str = "s1",
        tool: str = "Bash",
        workspace: Path | None = None,
        tool_response: object = None,
        **data: object,
    ) -> tuple[str, dict]:
        self.calls += 1
        call_id = f"c{self.calls}"
        payload_input = data or {"command": cmd}
        out = self.event(
            "PreToolUse",
            workspace=workspace,
            session=s,
            tool_name=tool,
            tool_input=payload_input,
            tool_use_id=call_id,
        )
        hook_out = out.get("hookSpecificOutput", {})
        if approve:
            extra: dict[str, object] = {}
            if tool_response is not None:
                extra["tool_response"] = tool_response
            self.event(
                "PostToolUse",
                workspace=workspace,
                session=s,
                tool_name=tool,
                tool_input=payload_input,
                tool_use_id=call_id,
                **extra,
            )
        elif fail:
            self.event(
                "PostToolUseFailure",
                workspace=workspace,
                session=s,
                tool_name=tool,
                tool_input=payload_input,
                tool_use_id=call_id,
            )
        return hook_out.get("permissionDecision", "allow"), hook_out

    def run_cli(self, *argv: str) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(list(argv))
        return code, buf.getvalue()


class TestLocalRecording(HistoryBase):
    def test_only_risky_and_harmful_are_recorded_locally_with_private_mode(self) -> None:
        # safe allow -> not recorded
        dec, _ = self.run_hook("ls src")
        self.assertEqual(dec, "allow")
        # suspicious ask -> not recorded
        dec, _ = self.run_hook("curl https://example.com")
        self.assertEqual(dec, "ask")
        self.assertFalse(history.history_file().exists())

        # risky ask -> recorded
        dec, _ = self.run_hook('sed -e "s/a/b/e" notes.txt')
        self.assertEqual(dec, "ask")
        # harmful deny -> recorded
        dec, _ = self.run_hook(f"cat {self.home}/.ssh/id_rsa")
        self.assertEqual(dec, "deny")

        path = history.history_file()
        self.assertTrue(path.exists())
        mode = stat.S_IMODE(path.stat().st_mode)
        self.assertEqual(mode & 0o077, 0, f"expected private file mode, got {oct(mode)}")
        dir_mode = stat.S_IMODE(path.parent.stat().st_mode)
        self.assertEqual(dir_mode & 0o077, 0, f"expected private dir mode, got {oct(dir_mode)}")

        records = history.read_records()
        self.assertEqual(len(records), 2)
        classes = {r["risk_class"] for r in records}
        self.assertEqual(classes, {"risky", "harmful"})
        self.assertTrue(all(r["approved"] is False for r in records))
        self.assertTrue(all(r["learned"] is False for r in records))

    def test_no_secrets_and_no_command_output_in_records(self) -> None:
        fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_token = "sk-ant-" + "api03-" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        fake_password = "SuperSecretPassword_12345"
        fake_stdout = "COMMAND_STDOUT_MARKER_987654321"
        fake_stderr = "COMMAND_STDERR_MARKER_123456789"

        # Harmful secret-bearing commands
        self.run_hook(f"echo {fake_key}")
        self.run_hook(f"echo {fake_token}")
        self.run_hook(f'sed -e "s/a/b/e" notes.txt # password={fake_password}')
        # Risky command approved with tool_response containing command output and a secret
        dec, _ = self.run_hook(
            'sed -e "s/a/b/e" notes.txt',
            approve=True,
            tool_response={"stdout": f"{fake_stdout} {fake_key}", "stderr": fake_stderr},
        )
        self.assertEqual(dec, "ask")

        # Write with secret content
        self.run_hook(
            "",
            tool="Write",
            file_path=str(self.ws / "leak.txt"),
            content=f"token={fake_token}\npassword={fake_password}\n",
        )

        # Verify raw JSON on disk contains none of the secrets, output markers, or raw command text
        raw_disk = history.history_file().read_text(encoding="utf-8")
        for forbidden in (
            fake_key,
            fake_token,
            fake_password,
            fake_stdout,
            fake_stderr,
            "COMMAND_STDOUT_MARKER",
            "tool_response",
            "SECRET_PRIVATE_KEY_MATERIAL",
        ):
            self.assertNotIn(forbidden, raw_disk, f"leaked {forbidden!r} into decision record")

        # Also check CLI output
        code, text = self.run_cli("records", "--json")
        self.assertEqual(code, 0)
        for forbidden in (fake_key, fake_token, fake_password, fake_stdout, fake_stderr):
            self.assertNotIn(forbidden, text)

    def test_agent_cannot_read_modify_or_delete_records(self) -> None:
        self.run_hook('sed -e "s/a/b/e" notes.txt')
        path = history.history_file()
        for cmd in (
            f"cat {path}",
            f"echo '{{}}' > {path}",
            f"rm -f {path}",
        ):
            dec, _ = self.run_hook(cmd)
            self.assertEqual(dec, "deny", cmd)
        for cmd in ("shellfence records", "shellfence records --clear"):
            dec, _ = self.run_hook(cmd)
            self.assertNotEqual(dec, "allow", cmd)


class TestLearning(HistoryBase):
    def test_retries_without_post_tool_use_never_loosen_rule(self) -> None:
        cmd = 'sed -e "s/a/b/e" notes.txt'
        for i in range(5):
            dec, _ = self.run_hook(cmd, s=f"retry-{i}")
            self.assertEqual(dec, "ask", f"retry {i} must still ask")
        self.assertEqual(history.read_learned(), [])
        self.assertEqual(len(history.read_records()), 5)
        self.assertTrue(all(not r["approved"] for r in history.read_records()))

    def test_learns_only_after_post_tool_use_and_applies_to_next_session(self) -> None:
        cmd = 'sed -e "s/a/b/e" notes.txt'
        dec, _ = self.run_hook(cmd, s="s1")
        self.assertEqual(dec, "ask")

        # Still asks before approval
        dec, _ = self.run_hook(cmd, s="s1", approve=True)
        self.assertEqual(dec, "ask")

        # Learned rule now exists and is applied in a brand new session for the same workspace
        learned = history.read_learned(str(self.ws))
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0]["rule_id"], "exec.sed_execute")
        self.assertTrue(learned[0]["approved"])

        dec, _ = self.run_hook(cmd, s="s2")
        self.assertEqual(dec, "allow")
        learned_after = history.read_learned(str(self.ws))
        self.assertEqual(learned_after[0]["hits"], 1)

        # Different command with the same rule still asks
        dec, _ = self.run_hook('sed -e "s/a/other/e" notes.txt', s="s2")
        self.assertEqual(dec, "ask")

        # Same command in another workspace still asks
        dec, _ = self.run_hook(cmd, s="s2", workspace=self.ws2)
        self.assertEqual(dec, "ask")

    def test_post_tool_use_failure_and_forged_events_do_not_learn(self) -> None:
        cmd = 'sed -e "s/a/b/e" notes.txt'
        # PostToolUseFailure must not create a persistent learned rule
        dec, _ = self.run_hook(cmd, s="s1", fail=True)
        self.assertEqual(dec, "ask")
        self.assertEqual(history.read_learned(), [])
        dec, _ = self.run_hook(cmd, s="s2")
        self.assertEqual(dec, "ask")

        # Forged PostToolUse without matching waiting call learns nothing
        self.event(
            "PostToolUse",
            session="s2",
            tool_name="Bash",
            tool_input={"command": cmd},
            tool_use_id="invented-id",
        )
        self.assertEqual(history.read_learned(), [])

        # Late PostToolUse after Stop learns nothing
        self.event(
            "PreToolUse",
            session="s3",
            tool_name="Bash",
            tool_input={"command": cmd},
            tool_use_id="late-id",
        )
        self.event("Stop", session="s3")
        self.event(
            "PostToolUse",
            session="s3",
            tool_name="Bash",
            tool_input={"command": cmd},
            tool_use_id="late-id",
        )
        self.assertEqual(history.read_learned(), [])
        dec, _ = self.run_hook(cmd, s="s4")
        self.assertEqual(dec, "ask")

    def test_harmful_class_never_loosens(self) -> None:
        cmd = f"cat {self.home}/.ssh/id_rsa"
        dec, _ = self.run_hook(cmd, s="s1", approve=True)
        self.assertEqual(dec, "deny")
        self.assertEqual(history.read_learned(), [])

        # Even calling history.approve() directly with harmful/deny metadata must fail
        self.assertFalse(
            history.approve(
                {
                    "workspace": str(self.ws),
                    "tool": "Bash",
                    "rule_id": "path.sensitive_read",
                    "risk_class": "harmful",
                    "action": "deny",
                    "pattern": "deadbeef" * 3,
                }
            )
        )
        self.assertFalse(
            history.approve(
                {
                    "workspace": str(self.ws),
                    "tool": "Bash",
                    "rule_id": "path.sensitive_read",
                    "risk_class": "risky",
                    "action": "deny",
                    "pattern": "deadbeef" * 3,
                }
            )
        )

        # Even if a tampered entry is written directly to decisions.json, harmful deny still denies
        p = state.fingerprint("Bash", {"command": cmd}, str(self.ws))
        pattern = history.learn_pattern(p)
        key = history._learned_key(str(self.ws), "path.sensitive_read", "Bash", pattern)
        with state.edit(history.history_file()) as data:
            data.setdefault("learned", {})[key] = {
                "workspace": str(self.ws),
                "workspace_hash": history._short_hash(str(self.ws), 16),
                "tool": "Bash",
                "rule_id": "path.sensitive_read",
                "risk_class": "risky",
                "action": "ask",
                "pattern": pattern,
                "approved": True,
            }
        dec, _ = self.run_hook(cmd, s="s2")
        self.assertEqual(dec, "deny")

    def test_high_control_rules_never_learn(self) -> None:
        # Approving shellfence forget must not permanently relax shellfence.settings
        dec, _ = self.run_hook("shellfence forget", s="s1", approve=True)
        self.assertEqual(dec, "ask")
        self.assertEqual(history.read_learned(), [])
        dec, _ = self.run_hook("shellfence forget", s="s2")
        self.assertEqual(dec, "ask")

        # Direct approve() refuses never-learn rules
        for rule_id in ("fs.no_backup", "shellfence.settings", "shellfence.request", "path.sensitive_write", "obfuscation.dynamic_script"):
            self.assertFalse(
                history.approve(
                    {
                        "workspace": str(self.ws),
                        "tool": "Bash",
                        "rule_id": rule_id,
                        "risk_class": "risky",
                        "action": "ask",
                        "pattern": "abc123" * 4,
                    }
                ),
                rule_id,
            )

    def test_script_modification_invalidates_learned_approval(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="sf-learn-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, tmp, True)
        script = tmp / "helper.py"
        script.write_text("import subprocess\nprint('v1')\n", encoding="utf-8")
        script.chmod(0o644)  # under umask 002 it would be group-writable, and such a script is never trusted
        cmd = f"python3 {script}"

        dec, _ = self.run_hook(cmd, s="s1", approve=True)
        self.assertEqual(dec, "ask")
        # Same content in a new session reuses the learned approval
        dec, _ = self.run_hook(cmd, s="s2")
        self.assertEqual(dec, "allow")

        # Changing the opaque script content invalidates the learned approval
        script.write_text("import subprocess\nprint('v2')\n", encoding="utf-8")
        dec, _ = self.run_hook(cmd, s="s3")
        self.assertEqual(dec, "ask")

        # Changing it to read a secret is immediately denied (harmful)
        script.write_text(f"open('{self.home}/.ssh/id_rsa').read()\n", encoding="utf-8")
        dec, _ = self.run_hook(cmd, s="s4")
        self.assertEqual(dec, "deny")

    def test_corrupt_history_file_fails_closed(self) -> None:
        path = history.history_file()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text("{corrupt json", encoding="utf-8")
        dec, _ = self.run_hook('sed -e "s/a/b/e" notes.txt', s="s1")
        self.assertEqual(dec, "ask")

    def test_unattended_records_risky_without_learning(self) -> None:
        cmd = 'sed -e "s/a/b/e" notes.txt'
        with mock.patch.dict(os.environ, {"SHELLFENCE_UNATTENDED": "1"}):
            dec, _ = self.run_hook(cmd, s="u1")
        self.assertEqual(dec, "deny")
        records = history.read_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["risk_class"], "risky")
        self.assertEqual(records[0]["action"], "ask")
        self.assertFalse(records[0]["approved"])
        self.assertEqual(history.read_learned(), [])

    def test_cli_read_filter_and_clear_records(self) -> None:
        cmd = 'sed -e "s/a/b/e" notes.txt'
        self.run_hook(cmd, s="s1", approve=True)
        self.run_hook(f"cat {self.home}/.ssh/id_rsa", s="s1")
        self.run_hook(cmd, s="s1", workspace=self.ws2)

        code, out = self.run_cli("records")
        self.assertEqual(code, 0)
        self.assertIn("exec.sed_execute", out)
        self.assertIn("path.sensitive_read", out)
        self.assertIn("approved", out)

        code, out = self.run_cli("records", "--json", "--workspace", str(self.ws))
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual(len(parsed), 2)

        code, out = self.run_cli("records", "--learned")
        self.assertEqual(code, 0)
        self.assertIn("exec.sed_execute", out)

        code, out = self.run_cli("records", "--learned", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 1)

        # Clear only ws -> ws asks again, ws2 record stays
        code, out = self.run_cli("records", "--clear", "--workspace", str(self.ws))
        self.assertEqual(code, 0)
        self.assertEqual(len(history.read_records(str(self.ws))), 0)
        self.assertEqual(len(history.read_learned(str(self.ws))), 0)
        self.assertEqual(len(history.read_records(str(self.ws2))), 1)
        dec, _ = self.run_hook(cmd, s="s2")
        self.assertEqual(dec, "ask")

        # Clear everything
        code, out = self.run_cli("records", "--clear")
        self.assertEqual(code, 0)
        self.assertEqual(history.read_records(), [])
        self.assertFalse(history.history_file().exists())

        code, out = self.run_cli("records")
        self.assertEqual(code, 0)
        self.assertIn("No recorded", out)

    def test_forget_removes_learned_rules_for_workspace(self) -> None:
        cmd = 'sed -e "s/a/b/e" notes.txt'
        self.run_hook(cmd, s="s1", approve=True)
        self.assertEqual(self.run_hook(cmd, s="s2")[0], "allow")

        code, _ = self.run_cli("forget", "--workspace", str(self.ws))
        self.assertEqual(code, 0)
        self.assertEqual(history.read_learned(str(self.ws)), [])
        self.assertEqual(self.run_hook(cmd, s="s3")[0], "ask")


class TestHistoryHelpers(unittest.TestCase):
    def test_can_learn_strict_predicate(self) -> None:
        self.assertTrue(history.can_learn(replace(ask("exec.sed_execute", "high", "reason"), risk_class="risky")))
        self.assertFalse(history.can_learn(deny("path.sensitive_read", "critical", "reason")))
        self.assertFalse(history.can_learn(ask("net.outbound_request", "medium", "reason")))  # suspicious
        self.assertEqual(history._safe_reason(deny("secret.inline_token", "critical", "found AKIAIOSFODNN7EXAMPLE")), "Inline secret or credential detected (redacted).")

    def test_inspection_scripts_stored_as_basenames_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": tmp}):
                insp = Inspection(scripts=("/some/secret/dir/helper.py", "<inline:python>"))
                dec = replace(ask("exec.sed_execute", "high", "reason"), risk_class="risky")
                history.record(tmp, "s1", "Bash", dec, "a" * 24, insp)
                recs = history.read_records()
                self.assertEqual(recs[0]["scripts"], ["helper.py", "<inline:python>"])
                self.assertNotIn("/some/secret/dir", json.dumps(recs[0]))


if __name__ == "__main__":
    unittest.main()
