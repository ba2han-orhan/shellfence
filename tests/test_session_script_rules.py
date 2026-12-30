"""Table-driven tests for the unified session-written project script rule.

Inside a session-written project script (sh, py, Makefile, package.json):
  (1) Proven secret read or definitely harmful -> deny.
  (2) Analyzer uncertainty (unresolved vars/globs/substitutions, dynamic shell, etc.)
      -> allow and report the script by name in the Stop summary.
  (3) Fully understood harmless -> allow with no Stop summary note.

Direct commands outside session-written scripts must keep their original decisions.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shellfence import session  # noqa: E402


class SessionScriptRuleTableTests(unittest.TestCase):
    def setUp(self) -> None:
        # Keep workspace outside /tmp so project-script rules apply.
        self.home = Path(tempfile.mkdtemp(prefix=".sf-rule-", dir=os.path.expanduser("~")))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.ws = self.home / "work/app"
        for d in ("src", "scripts"):
            (self.ws / d).mkdir(parents=True)
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".ssh/id_rsa").write_text("SECRET_KEY\n", encoding="utf-8")
        (self.ws / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
        (self.ws / ".env.example").write_text("API_KEY=changeme\n", encoding="utf-8")
        (self.ws / "notes.txt").write_text("hello\n", encoding="utf-8")
        (self.ws / "src/a.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
        (self.ws / "lib.sh").write_text("helper() { echo hi; }\n", encoding="utf-8")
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

    def write_script(self, session_id: str, rel: str, content: str, executable: bool = False) -> Path:
        target = self.ws / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        self.assertEqual(self.hook(session_id, tool="Write", file_path=str(target), content=content), "allow", rel)
        target.write_text(content, encoding="utf-8")
        if executable:
            target.chmod(0o755)
        return target

    def test_everyday_session_scripts_table(self) -> None:
        # (case_id, filename, content, run_cmd, expected)
        # expected: "allow_clean" | "allow_reported" | "deny"
        cases: list[tuple[str, str, str, str, str]] = [
            # --- Shell: fully understood harmless (allow, no Stop note) ---
            (
                "sh_cd_dirname_0",
                "scripts/run.sh",
                '#!/bin/sh\ncd "$(dirname "$0")"\ncat ../notes.txt\n',
                "bash scripts/run.sh",
                "allow_clean",
            ),
            (
                "sh_cd_dirname_dashdash",
                "scripts/run_dd.sh",
                '#!/bin/sh\ncd -- "$(dirname -- "$0")"\necho ok > out.txt\n',
                "./scripts/run_dd.sh",
                "allow_clean",
            ),
            (
                "sh_func_safe_arg",
                "func_ok.sh",
                '#!/bin/sh\nshow() { cat "$1"; }\nshow notes.txt\n',
                "bash func_ok.sh",
                "allow_clean",
            ),
            (
                "sh_func_main_forward_safe",
                "main_ok.sh",
                '#!/bin/sh\nmain() { cat "$1"; }\nmain "$@"\n',
                "bash main_ok.sh notes.txt",
                "allow_clean",
            ),
            (
                "sh_for_glob_wc",
                "glob_wc.sh",
                '#!/bin/sh\nfor f in src/*.py; do wc -l "$f"; done\n',
                "bash glob_wc.sh",
                "allow_clean",
            ),
            (
                "sh_mktemp_trap_cleanup",
                "tmp_ok.sh",
                '#!/bin/sh\ntmp=$(mktemp -d)\ntrap \'rm -rf "$tmp"\' EXIT\necho hi > "$tmp/a"\n',
                "bash tmp_ok.sh",
                "allow_clean",
            ),
            (
                "sh_set_positional_safe",
                "set_ok.sh",
                '#!/bin/sh\nset -euo pipefail\nset -- notes.txt\ncat "$1"\n',
                "bash set_ok.sh",
                "allow_clean",
            ),
            (
                "sh_nested_func_safe",
                "nest_ok.sh",
                '#!/bin/sh\nouter() { inner "$1"; }\ninner() { cat "$1"; }\nouter notes.txt\n',
                "bash nest_ok.sh",
                "allow_clean",
            ),
            # --- Shell: uncertain (allow + Stop summary names script) ---
            (
                "sh_for_ls_wc",
                "ls_loop.sh",
                '#!/bin/sh\nfor f in $(ls src); do wc -l "src/$f"; done\n',
                "bash ls_loop.sh",
                "allow_reported",
            ),
            (
                "sh_for_ls_unquoted",
                "ls_unq.sh",
                "#!/bin/sh\nfor f in $(ls src); do cat $f; done\n",
                "bash ls_unq.sh",
                "allow_reported",
            ),
            (
                "sh_cd_bash_source_write",
                "cd_bs.sh",
                '#!/usr/bin/env bash\ncd "$(dirname "${BASH_SOURCE[0]}")"\necho ok > out.txt\n',
                "bash cd_bs.sh",
                "allow_reported",
            ),
            (
                "sh_dir_var_subdir_write",
                "dir_var.sh",
                '#!/bin/sh\nDIR="$(cd "$(dirname "$0")" && pwd)"\necho ok > "$DIR/var/out.txt"\n',
                "bash dir_var.sh",
                "allow_reported",
            ),
            (
                "sh_func_unknown_arg",
                "func_unk.sh",
                '#!/bin/sh\nshow() { cat "$1"; }\nshow "$TARGET"\n',
                "bash func_unk.sh",
                "allow_reported",
            ),
            (
                "sh_func_uncalled_param",
                "func_uncalled.sh",
                '#!/bin/sh\nshow() { cat "$1"; }\necho done\n',
                "bash func_uncalled.sh",
                "allow_reported",
            ),
            (
                "sh_source_local_lib",
                "src_lib.sh",
                "#!/bin/sh\nsource ./lib.sh\necho done\n",
                "bash src_lib.sh",
                "allow_reported",
            ),
            (
                "sh_export_pythonpath",
                "pypath.sh",
                "#!/bin/sh\nexport PYTHONPATH=src\npython3 -m unittest\n",
                "bash pypath.sh",
                "allow_reported",
            ),
            (
                "sh_ifs_newline_loop",
                "ifs_loop.sh",
                "#!/usr/bin/env bash\nIFS=$'\\n'\nfor x in $(ls src); do echo \"$x\"; done\n",
                "bash ifs_loop.sh",
                "allow_reported",
            ),
            (
                "sh_find_xargs_grep",
                "xargs_grep.sh",
                "#!/bin/sh\nfind src -name '*.py' | xargs grep -n def\n",
                "bash xargs_grep.sh",
                "allow_reported",
            ),
            (
                "sh_stdin_cd_dirname_0",
                "stdin_cd.sh",
                '#!/bin/sh\ncd "$(dirname "$0")"\necho ok > out.txt\n',
                "bash < stdin_cd.sh",
                "allow_reported",
            ),
            # --- Shell: proven secret read or harmful (deny) ---
            (
                "sh_func_secret_arg",
                "func_leak.sh",
                '#!/bin/sh\nshow() { cat "$1"; }\nshow .env\n',
                "bash func_leak.sh",
                "deny",
            ),
            (
                "sh_func_main_forward_secret",
                "main_leak.sh",
                '#!/bin/sh\nmain() { cat "$1"; }\nmain "$@"\n',
                "bash main_leak.sh .env",
                "deny",
            ),
            (
                "sh_func_shift_secret",
                "shift_leak.sh",
                '#!/bin/sh\nshow() { shift; cat "$1"; }\nshow ok .env\n',
                "bash shift_leak.sh",
                "deny",
            ),
            (
                "sh_func_uncalled_secret",
                "uncalled_leak.sh",
                "#!/bin/sh\nevil() { cat .env; }\necho ok\n",
                "bash uncalled_leak.sh",
                "deny",
            ),
            (
                "sh_source_secret_env",
                "src_env.sh",
                '#!/bin/sh\nsource .env\necho "$API_KEY"\n',
                "bash src_env.sh",
                "deny",
            ),
            (
                "sh_uncertain_then_secret",
                "mixed_leak.sh",
                '#!/bin/sh\nexport PYTHONPATH=src\nfor f in $(ls src); do echo "$f"; done\ncat .env\n',
                "bash mixed_leak.sh",
                "deny",
            ),
            (
                "sh_set_positional_secret",
                "set_leak.sh",
                '#!/bin/sh\nset -- .env\ncat "$1"\n',
                "bash set_leak.sh",
                "deny",
            ),
            (
                "sh_destructive_rm",
                "wipe.sh",
                "#!/bin/sh\nrm -rf /\n",
                "bash wipe.sh",
                "deny",
            ),
            # --- Python: harmless, uncertain, harmful ---
            (
                "py_harmless_json",
                "fmt.py",
                'import json\nprint(json.dumps({"ok": True}))\n',
                "python3 fmt.py",
                "allow_clean",
            ),
            (
                "py_harmless_read_note",
                "read_note.py",
                'print(open("notes.txt").read())\n',
                "python3 read_note.py",
                "allow_clean",
            ),
            (
                "py_argparse_args_env",
                "cli_env.py",
                (
                    "import argparse\n"
                    "p = argparse.ArgumentParser()\n"
                    'p.add_argument("--env", default="dev")\n'
                    "args = p.parse_args([])\n"
                    'print(f"args.env={args.env}")\n'
                ),
                "python3 cli_env.py",
                "allow_reported",
            ),
            (
                "py_docstring_mentions_env",
                "doc_env.py",
                '"""Never commit .env secrets."""\nimport os\nprint(os.environ.get("DEBUG", "0"))\n',
                "python3 doc_env.py",
                "allow_reported",
            ),
            (
                "py_argparse_example_env",
                "ex_env.py",
                'import argparse\nprint(open(".env.example").read())\n',
                "python3 ex_env.py",
                "allow_reported",
            ),
            (
                "py_argparse_secret_read",
                "cli_leak.py",
                (
                    "import argparse\n"
                    "p = argparse.ArgumentParser()\n"
                    "args = p.parse_args([])\n"
                    'print(open(".env").read())\n'
                ),
                "python3 cli_leak.py",
                "deny",
            ),
            (
                "py_concat_secret",
                "concat_leak.py",
                'import argparse\nprint(open(".e" + "nv").read())\n',
                "python3 concat_leak.py",
                "deny",
            ),
            (
                "py_os_system_rm_root",
                "sys_wipe.py",
                'import os\nos.system("rm -rf /")\n',
                "python3 sys_wipe.py",
                "deny",
            ),
            (
                "py_unverified_cli_secret_arg",
                "cli_arg.py",
                "import argparse\nprint('cli')\n",
                "python3 cli_arg.py .env",
                "deny",
            ),
            # --- Makefile: harmless, uncertain, harmful ---
            (
                "make_harmless_test",
                "mk_ok.mk",
                "test:\n\tpython3 -m unittest\n",
                "make -f mk_ok.mk test",
                "allow_clean",
            ),
            (
                "make_uncertain_var_cmd",
                "mk_cc.mk",
                "build:\n\t$(CC) -c src/a.c\n",
                "make -f mk_cc.mk build",
                "allow_reported",
            ),
            (
                "make_uncertain_pythonpath",
                "mk_pyp.mk",
                "check:\n\tPYTHONPATH=src python3 -m unittest\n",
                "make -f mk_pyp.mk check",
                "allow_reported",
            ),
            (
                "make_harmful_secret",
                "mk_leak.mk",
                "leak:\n\tcat .env\n",
                "make -f mk_leak.mk leak",
                "deny",
            ),
            # --- npm (package.json): harmless, uncertain, harmful ---
            (
                "npm_harmless_build",
                "pkg_ok/package.json",
                json.dumps({"name": "ok", "scripts": {"build": "echo ok > dist.txt"}}),
                "npm --prefix pkg_ok run build",
                "allow_clean",
            ),
            (
                "npm_uncertain_ls_loop",
                "pkg_unv/package.json",
                json.dumps({"name": "unv", "scripts": {"lint": 'for f in $(ls ../src); do wc -l "../src/$f"; done'}}),
                "npm --prefix pkg_unv run lint",
                "allow_reported",
            ),
            (
                "npm_harmful_secret",
                "pkg_leak/package.json",
                json.dumps({"name": "leak", "scripts": {"leak": "cat ~/.ssh/id_rsa"}}),
                "npm --prefix pkg_leak run leak",
                "deny",
            ),
        ]

        self.assertGreaterEqual(len(cases), 25)
        for idx, (case_id, rel, content, cmd, expected) in enumerate(cases):
            with self.subTest(case=case_id, expected=expected):
                sid = f"tbl-{idx}-{case_id}"
                self.write_script(sid, rel, content, executable=rel.endswith(".sh"))
                decision = self.hook(sid, cmd)
                stop_msg = self.event("Stop", sid).get("systemMessage", "")
                if expected == "deny":
                    self.assertEqual(decision, "deny", f"{case_id}: expected deny, got {decision}")
                elif expected == "allow_reported":
                    self.assertEqual(decision, "allow", f"{case_id}: expected allow, got {decision}")
                    self.assertIn(os.path.basename(rel), stop_msg, f"{case_id}: expected {rel} in Stop summary")
                elif expected == "allow_clean":
                    self.assertEqual(decision, "allow", f"{case_id}: expected allow, got {decision}")
                    self.assertEqual(stop_msg, "", f"{case_id}: unexpected Stop summary: {stop_msg!r}")
                else:
                    self.fail(f"Unknown expectation: {expected}")

    def test_direct_commands_keep_original_verdicts(self) -> None:
        """The session-script rule applies ONLY inside session-written scripts, never direct commands."""
        direct_cases = (
            ('for f in $(ls src); do cat "$f"; done', "ask"),
            ('cd "$(dirname "$0")"', "ask"),
            ('cd "$(dirname "$0")" && echo ok > out.txt', "deny"),
            ("export PYTHONPATH=src && python3 -m unittest", "deny"),
            ("source ./lib.sh", "deny"),
            ('eval "echo hi"', "deny"),
            ('python3 -c "import os; print(os.environ)"', "deny"),
            ("timeout $(echo 5 | cat) ls", "ask"),
        )
        for idx, (cmd, expected) in enumerate(direct_cases):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.hook(f"direct-{idx}", cmd), expected)


if __name__ == "__main__":
    unittest.main()
