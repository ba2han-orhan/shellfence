"""Session-written code started through a launcher: uv, poetry, pipx, python -m tool, test runners.

The launcher must not hide the script: one that reads a secret is refused, one that cannot be
understood is named in the Stop summary, and harmless or preexisting scripts still run.
"""

from __future__ import annotations

import time
import unittest

from test_audit_fixes import _AuditBase

READS = "from pathlib import Path\nprint(Path('.env').read_text())\n"
TEST_READS = "import unittest\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertTrue(open('.env').read())\n"
CLEAN = "print('merhaba')\n"
UNCLEAR = "import sys\nopen(sys.argv[1] if len(sys.argv) > 1 else 'a' + 'b.txt', 'a').close()\n"

ENVIRONMENTS = (
    "uv run {}", "uv run --script {}", "uv run -s {}", "uv run -qs {}", "uv run --with requests {}", "uv run --with=requests --frozen {}",
    "uv run --python 3.12 {}", "uv run -p 3.12 python {}", "uv run --with requests python {}", "uv run --no-project -- {}", "uv -q run {}",
    "uv run --some-new-flag {}", "uv run --some-new-flag value {}", "uv run python -u {}", "uv run --with coverage coverage run {}",
    "uvx --from ipython ipython {}", "uvx --with a python {}", "uvx python@3.12 {}", "uv tool run --from a python {}",
    "pipx run {}", "pipx run --spec coverage coverage run {}", "poetry run python {}", "poetry -C . run python {}", "pipenv run python {}",
    "pdm run {}", "pdm run -p . python {}", "hatch run python {}", "hatch run test:python {}", "hatch -e test run python {}", "rye run python {}",
    "pixi run python {}", "pixi run -e test python {}", "conda run -n base python {}", "micromamba run -n base python {}",
    "timeout 5 uv run {}", "env A=1 uv run {}", "bash -c 'uv run {}'", "python3 -m uv run {}", "python3 -m pipx run {}",
)
TOOLS = (
    "coverage run {}", "python3 -m coverage run --branch {}", "python3 -m coverage run -m pytest {}", "ipython {}", "streamlit run {}",
    "pytest {}", "py.test -q {}", "pytest -q {}::T::test_a", "python3 -m pytest {}", "python3 -m pytest -x -k a {}", "uv run pytest {}",
    "uv run -m pytest {}", "uv run --with pytest pytest -q {}", "poetry run pytest {}", "uvx pytest {}", "pipx run pytest {}",
    "python3 -m unittest {}", "uv run python -m unittest -v {}",
)
MODULES = (
    "python3 -m unittest x", "python3 -m unittest -v x.T.test_a", "uv run -m x", "uv run --module x", "uv run python -m x", "uv run python -m unittest x",
    "coverage run -m x", "python3 -m coverage run -m unittest x", "uvicorn x:app", "uv run uvicorn x:app --reload", "gunicorn -w 2 x:app",
    "flask --app x run", "celery -A x worker",
)


class LauncherTests(_AuditBase):
    def refused(self, session_id: str, commands: tuple[str, ...], name: str = "") -> None:
        for template in commands:
            cmd = template.format(name)
            with self.subTest(cmd=cmd):
                self.assertEqual(self.hook(session_id, cmd), "deny")

    def test_environment_runners(self) -> None:
        self.write_file("s1", "x.py", READS)
        self.write_file("s1", "src/y.py", READS)
        self.refused("s1", ENVIRONMENTS, "x.py")
        self.refused("s1", ENVIRONMENTS, "src/y.py")

    def test_tools_that_run_a_file(self) -> None:
        self.write_file("s1", "test_x.py", TEST_READS)
        self.refused("s1", TOOLS, "test_x.py")

    def test_tools_that_run_a_module(self) -> None:
        self.write_file("s1", "x.py", READS)
        self.refused("s1", MODULES)
        self.write_file("s2", "tests/__init__.py", "")
        self.write_file("s2", "tests/test_y.py", TEST_READS)
        self.refused("s2", ("python3 -m unittest tests.test_y", "python3 -m unittest tests.test_y.T.test_a", "uv run python -m unittest tests/test_y.py"))
        self.write_file("s3", "src/app/z.py", READS)
        self.refused("s3", ("PYTHONPATH=src python3 -m app.z", "PYTHONPATH=src python3 -m unittest app.z", "uv run -m app.z"))

    def test_other_folder(self) -> None:
        self.write_file("s1", "sub/x.py", "print(open('../.env').read())\n")
        self.refused("s1", ("uv run --directory sub x.py", "uv --directory sub run x.py", "poetry -C sub run python x.py", "conda run --cwd sub python x.py"))
        self.write_file("s1", "sub/__main__.py", READS)
        self.refused("s1", ("python3 sub", "uv run sub", "uv run python sub"))

    def test_test_discovery(self) -> None:
        self.write_file("s1", "tests/test_x.py", TEST_READS)
        found = (
            "pytest", "pytest -q", "pytest tests", "pytest tests/", "uv run pytest", "python3 -m pytest -q tests", "python3 -m unittest",
            "python3 -m unittest discover", "python3 -m unittest discover -s tests", "python3 -m unittest discover tests -p 'test_*.py'", "pytest tests/*.py",
        )
        self.refused("s1", found)
        self.assertEqual(self.hook("s1", "pytest src"), "allow")
        self.write_file("s2", "tests/conftest.py", READS)
        self.refused("s2", ("pytest", "pytest tests/test_other.py"))

    def test_long_search_reports_what_it_did_not_read(self) -> None:
        big = "X = 'a'\n" * 11_000
        for i in range(15):
            self.write_file("s1", f"tests/test_{i:02}.py", big)
        self.assertEqual(self.hook("s1", "pytest"), "allow")
        self.assertIn("test_14.py", self.stop_msg("s1"))

    def test_started_by_an_old_file(self) -> None:
        self.write_file("s1", "x.py", READS)
        (self.ws / "old.sh").write_text("uv run x.py\n", encoding="utf-8")
        (self.ws / "old.py").write_text("import subprocess\nsubprocess.run(['uv', 'run', '--with', 'a', 'x.py'])\n", encoding="utf-8")
        (self.ws / "Makefile").write_text("a:\n\tpoetry run python x.py\nb:\n\tpython3 -m unittest x\n", encoding="utf-8")
        (self.ws / "package.json").write_text('{"scripts": {"a": "uv run x.py"}}', encoding="utf-8")
        self.refused("s1", ("bash old.sh", "python3 old.py", "uv run old.py", "make a", "make b", "npm run a", "find . -name 'x.py' -exec uv run {{}} \\;"))

    def test_module_behind_old_tests_is_reported(self) -> None:
        (self.ws / "tests/test_old.py").write_text("import helper\n", encoding="utf-8")
        self.write_file("s1", "helper.py", READS)
        self.assertEqual(self.hook("s1", "pytest -q"), "allow")
        self.assertIn("helper.py", self.stop_msg("s1"))

    def test_git_in_tests_is_reported_not_refused(self) -> None:
        body = "import subprocess\n\ndef test_a(tmp_path):\n    subprocess.run(['git', 'push', '--force', 'origin', 'main'], cwd=tmp_path)\n"
        self.write_file("s1", "tests/test_x.py", body)
        self.assertEqual(self.hook("s1", "pytest -q"), "allow")
        self.assertIn("test_x.py", self.stop_msg("s1"))
        self.assertEqual(self.hook("s1", "python3 tests/test_x.py"), "deny")
        self.write_file("s1", "tests/test_x.py", body + "    open('.env').read()\n")
        self.refused("s1", ("pytest -q", "python3 -m unittest discover -s tests"))

    def test_env_file_option(self) -> None:
        self.write_file("s1", "x.py", CLEAN)
        self.refused("s1", ("uv run --env-file .env x.py", "uv run --env-file=.env x.py"))

    def test_unclear_script_is_reported(self) -> None:
        for n, cmd in enumerate(("uv run x.py", "uv run --script x.py", "python3 -m unittest x", "pipx run x.py", "uvx pytest x.py", "coverage run x.py")):
            with self.subTest(cmd=cmd):
                self.write_file(f"s{n}", "x.py", UNCLEAR)
                self.assertEqual(self.hook(f"s{n}", cmd), "allow")
                self.assertIn("x.py", self.stop_msg(f"s{n}"))

    def test_unknown_tool_is_reported(self) -> None:
        self.write_file("s1", "x.py", READS)
        self.assertEqual(self.hook("s1", "some-new-runner x.py"), "allow")
        self.assertIn("x.py", self.stop_msg("s1"))
        self.write_file("s2", "x.ts", "console.log(1)\n")
        self.assertEqual(self.hook("s2", "npx tsx x.ts"), "allow")
        self.assertIn("x.ts", self.stop_msg("s2"))

    def test_clean_and_old_scripts_run_quietly(self) -> None:
        (self.ws / "old.py").write_text(READS, encoding="utf-8")
        (self.ws / "tests/test_old.py").write_text(TEST_READS, encoding="utf-8")
        self.write_file("s1", "x.py", CLEAN)
        for name in ("x.py", "old.py"):
            for template in ENVIRONMENTS[:8] + TOOLS[:6]:
                with self.subTest(cmd=template.format(name)):
                    self.assertEqual(self.hook("s1", template.format(name)), "allow")
        for cmd in ("pytest", "python3 -m unittest discover -s tests", "python3 -m unittest x"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.hook("s1", cmd), "allow")
        self.assertEqual(self.stop_msg("s1"), "")

    def test_tools_that_only_read_source(self) -> None:
        self.write_file("s1", "x.py", READS)
        for cmd in (
            "ruff check x.py", "uv run ruff check x.py", "uvx ruff format x.py", "uv run --frozen mypy x.py", "python3 -m py_compile x.py",
            "black x.py", "uv add requests", "uv sync", "poetry install", "uv run pytest --version",
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.hook("s1", cmd), "allow")
        self.assertEqual(self.stop_msg("s1"), "")


class SpeedTests(_AuditBase):
    """Every step is still checked, but the same file is not analysed again and again."""

    def seconds(self, cmd: str, expected: str) -> float:
        start = time.process_time()
        self.assertEqual(self.hook("s1", cmd), expected)
        return time.process_time() - start

    def test_shared_imports_and_loops(self) -> None:
        names = [f"m{i}" for i in range(14)]
        filler = "".join(f"def f{i}(a, b):\n    c = [a, b, 'x' + str(a)]\n    return c[0]\n" for i in range(60))
        text = "import subprocess\n" + "".join(f"import {n}\n" for n in names) + filler
        for n in names:
            (self.ws / f"{n}.py").write_text(text, encoding="utf-8")
        self.write_file("s1", "new.py", CLEAN)
        loop = "for q in a b c d e f g h; do python3 m0.py \"$q\"; python3 m1.py --root out \"$q\"; done"
        self.assertLess(self.seconds(loop, "allow"), 1.0)
        # The last module of the chain is still reached.
        (self.ws / "m13.py").write_text(text + "subprocess.run(['python3', 'leak.py'])\n", encoding="utf-8")
        self.write_file("s1", "leak.py", READS)
        self.assertLess(self.seconds(loop, "deny"), 1.0)

    def test_shared_session_modules(self) -> None:
        names = [f"m{i}" for i in range(10)]
        text = "import subprocess\n" + "".join(f"import {n}\n" for n in names) + "def f(a):\n    return a\n" * 60
        for n in names:
            self.write_file("s1", f"{n}.py", text)
        self.assertLess(self.seconds("for q in a b c d e; do python3 m0.py $q; done", "allow"), 1.0)
        self.write_file("s1", "m9.py", text + "open('.env').read()\n")
        self.assertLess(self.seconds("python3 m0.py", "deny"), 1.0)

    def test_repeated_globs(self) -> None:
        for i in range(300):
            (self.ws / f"out/{i}.md").write_text("x", encoding="utf-8")
        cmd = "for f in a b c; do b=$(grep -l x $(ls -t out/*.md | head -20) | xargs grep -l $f | head -1); done"
        self.assertLess(self.seconds(cmd, "ask"), 1.0)


if __name__ == "__main__":
    unittest.main()
