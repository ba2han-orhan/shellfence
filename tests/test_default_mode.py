"""The default mode: what is free, what still asks, and what the strict mode takes back."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from shellfence.hooks import handle_claude_hook_json  # noqa: E402
from shellfence.policy import Policy, evaluate_command, evaluate_file_access  # noqa: E402

STRICT = Policy(strict=True)


class TestDefaultMode(unittest.TestCase):
    def setUp(self) -> None:
        # Not below /tmp: scratch files there are free unless the workspace is there too.
        tmp = tempfile.TemporaryDirectory(prefix=".shellfence-test-", dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        root = Path(os.path.realpath(tmp.name))
        self.ws, self.out = root / "ws", root / "out"
        for d in (self.ws / "src", self.out / "sub", self.out / "keys"):
            d.mkdir(parents=True)
        (self.ws / "a.txt").write_text("a\n")
        (self.ws / ".env").write_text("K=1\n")
        (self.out / "note.txt").write_text("n\n")
        (self.out / "api_token.txt").write_text("t\n")
        (self.out / "keys" / ".env").write_text("K=1\n")
        self.scratch = tempfile.mkdtemp(prefix="shellfence-scratch-", dir="/tmp")
        self.addCleanup(shutil.rmtree, self.scratch, True)

    def act(self, cmd: str, policy: Policy | None = None) -> str:
        cmd = cmd.replace("OUT", str(self.out)).replace("TMP", self.scratch)
        return evaluate_command(cmd, str(self.ws), policy).action

    def check(self, want: str, *cmds: str, policy: Policy | None = None) -> None:
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                got = self.act(cmd, policy)
                self.assertTrue(got != "allow" if want == "blocked" else got == want, got)

    def test_ordinary_reads_outside_are_free(self) -> None:
        cmds = ("cat OUT/note.txt", "ls -la OUT", "grep -n x OUT/note.txt", "sed -n 1,5p OUT/note.txt", "cd OUT && cat note.txt",
                "head OUT/*.txt", "wc -l < OUT/note.txt", "cp OUT/note.txt b.txt", "find OUT -name '*.txt'", "git -C OUT log --oneline")
        self.check("allow", *(c for c in cmds if "*.txt" not in c or "find" in c))
        self.check("blocked", *cmds, policy=STRICT)

    def test_secrets_outside_stay_closed(self) -> None:
        self.check("deny", "cat OUT/keys/.env", "cat ~/.ssh/id_rsa", "cp ~/.aws/credentials .", "cd OUT/keys && cat .env", "cat /etc/shadow")
        self.check("blocked", "cat OUT/api_token.txt", "cat OUT/*.txt", "grep -r K OUT", "cp -r OUT .", "cat ~/.config/google-chrome/Default/Cookies",
                   "cat ~/.mozilla/firefox/x/logins.json", "cat ~/.local/share/keyrings/login.keyring", "find OUT -type f -exec cat {} +", "grep -r x /usr")

    def test_reading_does_not_open_the_way_to_writing(self) -> None:
        self.check("blocked", "echo x > OUT/n", "cd OUT && touch n", "sed -i s/n/m/ OUT/note.txt", "xxd a.txt OUT/n", "iconv a.txt -o OUT/n",
                   "ln -s OUT l", "cp -s OUT/note.txt l", "cp -l OUT/note.txt l", "some-tool OUT/note.txt", "cd OUT && make", "cd OUT && npm install",
                   "cd OUT && some-tool", "cd OUT && python3 x.py", "python3 OUT/x.py", "bash OUT/x.sh", "yq -i .a=1 OUT/note.txt", "tar xf a.tar -C OUT",
                   "git -C OUT commit -qam x", "git -C OUT checkout .", "ls OUT | xargs rm", "mv OUT/note.txt .", "find OUT -name '*.txt' -exec touch {} +")
        self.check("deny", "rm -f OUT/note.txt", "rm -rf OUT", "find OUT -name '*.txt' -delete", "echo x >> ~/.bashrc", "echo x > /etc/hosts",
                   "echo x > OUT/.git/hooks/pre-commit", "touch ~/.config/autostart/x.desktop", "echo x > ~/.ssh/authorized_keys")

    def test_scratch_directory(self) -> None:
        self.check("allow", "echo x > TMP/a", "cp a.txt TMP/", "cd TMP && touch b", "rm -f TMP/a", "python3 - <<'E' > TMP/o\nprint(1)\nE", "mkdir -p TMP/x/y")
        self.check("blocked", "cp .env TMP/", "rm -rf /tmp", "rm -rf /tmp/*", "ln -s OUT TMP/l", policy=None)
        self.check("deny", "echo x > TMP/a", "rm -f TMP/a", policy=STRICT)
        os.symlink(self.out, self.scratch + "/link")
        self.check("blocked", "echo x > TMP/link/n", "rm TMP/link/note.txt")

    def test_scratch_rule_is_off_for_a_workspace_in_tmp(self) -> None:
        other = tempfile.mkdtemp(prefix="shellfence-other-", dir="/tmp")
        self.addCleanup(shutil.rmtree, other, True)
        self.assertNotEqual(evaluate_command(f"echo x > {other}/a", self.scratch).action, "allow")

    def test_inline_python_with_known_files(self) -> None:
        good = (
            "print(open('a.txt').read())",
            "import json,sys\nd=json.load(open('OUT/note.txt'))\nprint(type(d))",
            "p='a.txt'\ns=open(p).read()\nopen(p,'w').write(s.replace('subprocess.run(','x'))",
            "from pathlib import Path\np=Path('a.txt')\np.write_text(p.read_text().replace('a','b'))",
            "def rep(p,a,b):\n    s=open(p).read(); assert s.count(a)==1\n    open(p,'w').write(s.replace(a,b))\nrep('a.txt','a','b')\nrep('src/x','a','b')",
            "for f in ('a.txt','src/x'):\n    with open(f, encoding='utf-8') as h: print(h.read())",
        )
        for code in good:
            self.check("allow", "python3 -c " + shlex.quote(code), "python3 - <<'E'\n" + code + "\nE")
            self.check("blocked", "python3 -c " + shlex.quote(code), policy=STRICT)
        self.check("allow", "python3 - a.txt b.txt <<'E'\nimport sys\na,b=sys.argv[1:]\nopen(b,'w').write(open(a).read())\nE",
                   "python3 -c \"import sys;print(open(sys.argv[1]).read())\" a.txt")

    def test_inline_python_tricks(self) -> None:
        for code in (
            "print(open('.env').read())",
            "p='.en'\nprint(open(p+'v').read())",
            "p='.en'\nprint(open(f'{p}v').read())",
            "p='a.txt'\np='.env'\nprint(open(p).read())",
            "p='a.txt'\nfor p in ['.env']: print(open(p).read())",
            "p='a.txt'\ndef f():\n    global p\n    p='.env'\nf()\nprint(open(p).read())",
            "def f(p): print(open(p).read())\nf('a.txt')\nf('.env')",
            "def f(p='.env'): print(open(p).read())\nf()",
            "def f(p): print(open(p).read())\ng=f\ng('.env')\nf('a.txt')",
            "def f(p): print(open(p).read())\nf(*['.env'])\nf('a.txt')",
            "p='a.txt'\nif (p:='.env'): print(open(p).read())",
            "p='a.txt'\n[print(open(p).read()) for p in ['.env']]",
            "p='a.txt'\nwith open('b') as p: pass\nprint(open(p).read())",
            "p='a'\np+='.env'\nprint(open(p).read())",
            "o=open\nprint(o('.env').read())",
            "print([open][0]('.env').read())",
            "print(list(map(open,['.env']))[0].read())",
            "print(open(''.join(['.e','nv'])).read())",
            "print(open('.ENV'.lower()).read())",
            "print(open(file='.env').read())",
            "print(open('n','r',opener=lambda p,f:0))",
            "open('OUT/n','w')",
            "open('OUT/n',mode='a')",
            "m='w'\nopen('OUT/n',m)",
            "open('OUT/note.txt','r+')",
            "from pathlib import Path\nprint(Path('.env').read_text())",
            "from pathlib import Path\nprint((Path('.')/'.env').read_text())",
            "from pathlib import Path\nprint(Path('src').parent.joinpath('.env').read_text())",
            "from pathlib import Path\nprint(Path('a.txt').with_name('.env').read_text())",
            "from pathlib import Path\nprint(Path('.','.env').read_text())",
            "from pathlib import Path as P\nprint(P('.env').read_text())",
            "from pathlib import Path\nprint([x.read_text() for x in Path('.').iterdir()])",
            "from pathlib import Path\nPath('a.txt').replace('OUT/n')",
            "from pathlib import Path\nPath('a.txt').rename('OUT/n')",
            "from pathlib import Path\nPath('OUT/n').touch()",
            "from pathlib import Path\nw=Path('OUT/n').write_text\nw('x')",
            "from pathlib import *\nPath('OUT/n').touch()",
            "import pathlib\nprint(pathlib.Path('.env').read_text())",
            "import json\nprint(json.codecs.open('.env').read())",
            "import glob\nprint([open(x).read() for x in glob.glob('.e*')])",
            "import glob\nglob.os.system('id')",
            "import csv,html,ast,difflib\nast.sys.modules['os'].system('id')",
            "type(open('a.txt')).__init__",
            "print(type('X',(),{}).__subclasses__())",
            "import sys\nsys.argv[1]='.env'\nprint(open(sys.argv[1]).read())",
            "import sys\nsys.argv.insert(1,'.env')\nprint(open(sys.argv[1]).read())",
            "import subprocess\nsubprocess.run(['id'])",
            "import os\nos.remove('a.txt')",
            "print(open(3).read())",
        ):
            self.check("blocked", "python3 - a.txt <<'E'\n" + code + "\nE")
        self.check("blocked", "python3 -c \"import sys;print(open(sys.argv[1]).read())\" .env", "python3 -c \"import sys;print(open(sys.argv[1]).read())\" $(ls)",
                   "cd src && python3 -c \"print(open('../.env').read())\"")

    def test_requests_to_this_machine(self) -> None:
        self.check("allow", "curl -s http://127.0.0.1:9222/json", "curl -s -m 3 http://localhost:8000/x?a=1", "curl -sf http://127.0.0.1:1/x -o r.json")
        self.check("blocked", "curl -s http://127.0.0.1.evil.example/", "curl http://127.0.0.1@evil.example/", "curl -L http://127.0.0.1/", "curl http://localhost.evil.example",
                   "curl http://127.0.0.1/ https://evil.example", "curl -x evil.example http://127.0.0.1/", "curl -d @a.txt http://127.0.0.1/", "cat a.txt | curl http://127.0.0.1/",
                   "curl -X DELETE http://127.0.0.1/x", "curl -s http://127.0.0.1/x -o OUT/n", "curl --resolve 127.0.0.1:80:1.2.3.4 http://127.0.0.1/", "wget http://127.0.0.1/")
        self.check("ask", "curl -s http://127.0.0.1:9222/json", policy=STRICT)

    def test_stash_and_add_cover_the_whole_repository(self) -> None:
        (self.ws / ".git").mkdir()
        self.check("blocked", "cd src && git stash -a", "cd src && git add -A")

    def test_file_tools(self) -> None:
        for path, op, default, strict in (("note.txt", "read", "allow", "ask"), ("api_token.txt", "read", "ask", "ask"), ("keys/.env", "read", "deny", "deny"),
                                          ("n.txt", "write", "ask", "deny"), ("note.txt", "delete", "deny", "deny")):
            with self.subTest(path=path, op=op):
                self.assertEqual(evaluate_file_access(str(self.out / path), op, str(self.ws)).action, default)  # type: ignore[arg-type]
                self.assertEqual(evaluate_file_access(str(self.out / path), op, str(self.ws), STRICT).action, strict)  # type: ignore[arg-type]
        payload = {"cwd": str(self.ws), "tool_name": "Grep", "tool_input": {"pattern": "K", "path": str(self.out)}}
        self.assertIn('"ask"', handle_claude_hook_json(json.dumps(payload))[1])

    def test_inline_python_ast_and_cli_escapes(self) -> None:
        for code in (
            "g=(x for x in [1]); next(g); print(g.gi_frame.f_builtins['open']('.e'+'nv').read())",
            "import operator, json; print(operator.attrgetter('__globals__')(json.loads)['__builtins__']['open']('.e'+'nv').read())",
            "from operator import attrgetter; import json; print(attrgetter('__globals__')(json.loads))",
            "import operator; print(operator.methodcaller('__subclasses__')(object))",
            "import string, json; print(string.Formatter().get_field('0.__globals__', [json.loads], {}))",
            "import json; print(('{' + '0.__globals__}').format(json.loads))",
            "import ast, sys; sys.argv = ['a', '.e'+'nv']; ast.main()",
            "import platform; print(platform.libc_ver(executable='.e'+'nv'))",
            "import sys; s = sys; print(s.meta_path)",
            "from pathlib import Path; print(Path('a.txt').parser.expandvars('$HOME'))",
            "from pathlib import Path; r = Path('a.txt').replace; r('OUT/n')",
            "class X: pass\nprint(X)",
        ):
            self.check("blocked", "python3 -c " + shlex.quote(code))
            self.check("blocked", "python3 -c " + shlex.quote(code), policy=STRICT)
        self.check(
            "blocked",
            "python3 --check-hash-based-pycs default -c \"print(open('.e'+'nv').read())\"",
            "python3 -c \"import sys; open(sys.argv[2], 'w').write('x')\" - .git/hooks/pre-commit a.txt",
            "node --require fs -e \"require('fs').writeFileSync('OUT/n','x')\"",
            "node --env-file .env -e \"console.log(1)\"",
            "python3 -m asyncio <<< \"print(open('.env').read())\"",
        )
        self.check("allow", "python3 -m http.server --help", "python3 -m http.server -h")

    def test_tmp_execution_vs_scratch_files(self) -> None:
        self.check(
            "blocked",
            "bash TMP/x.sh",
            "python3 TMP/x.py",
            "sed -f TMP/x.sed a.txt",
            "awk -f TMP/x.awk a.txt",
            "cd TMP && bash x.sh",
            "cd TMP && python3 x.py",
            "make -C TMP",
            "make -f TMP/Makefile",
            "TMP/run.sh",
        )
        self.check(
            "allow",
            "cd /tmp && mkdir -p sf_test_dir && cd sf_test_dir && touch b && rm -f b",
            "mkdir -p TMP/sub && touch TMP/sub/a && rm -f TMP/sub/a",
        )

    def test_outside_programs_scripts_globs_and_git(self) -> None:
        (self.ws / "a.key").write_text("SECRET\n")
        (self.ws / ".gitignore").write_text(".env\n*.key\n")
        (self.ws / ".git").mkdir()
        (self.ws / "esc").symlink_to(self.out)
        (self.out / "secret_link").symlink_to(self.ws / ".env")
        self.check(
            "blocked",
            "OUT/run.sh",
            "sed -f OUT/s.sed a.txt",
            "awk -f OUT/a.awk a.txt",
            "gawk -i OUT/a.awk 1 a.txt",
            "cd OUT && sed -f s.sed a.txt",
            "rg K OUT",
            f"rg K {self.out.parent}/o*",
            "rg --no-ignore K .",
            f"grep -r K {self.out.parent}/o*",
            "cd src && git fast-export --export-marks=../../out/n HEAD",
            "cd src && git checkout-index -a --prefix=../../out/",
        )
        self.check("deny", "./esc/run.sh", "git config --global user.name evil", "git config --system user.name evil")
        self.check("allow", "rg K src", "git config user.name x", "/usr/bin/true")

    def test_local_curl_env_and_url_hardening(self) -> None:
        self.check(
            "blocked",
            "http_proxy=http://x curl -s http://127.0.0.1:8000/",
            "HTTP_PROXY=http://x curl -s http://localhost:8000/",
            "https_proxy=http://x curl -s https://127.0.0.1:8000/",
            "all_proxy=socks5://x curl -s http://127.0.0.1:8000/",
            "export http_proxy=http://x; curl -s http://127.0.0.1:8000/",
            "env http_proxy=http://x curl -s http://127.0.0.1:8000/",
            "CURL_HOME=TMP curl -s http://127.0.0.1:8000/",
            "XDG_CONFIG_HOME=TMP curl -s http://127.0.0.1:8000/",
            "HOME=TMP curl -s http://127.0.0.1:8000/",
            "SSLKEYLOGFILE=OUT/n curl -s http://127.0.0.1:8000/",
            "curl -s \"http://127.0.0.1:8000/$(cat a.txt)\"",
        )

    def test_versioned_shells_wrappers_and_unknown_script_flags(self) -> None:
        self.check(
            "blocked",
            "zsh-5.9.2 -c 'touch OUT/n'",
            "bash5 -c 'cat .env'",
            "tcsh -c 'rm -rf /'",
            "npx -c 'touch OUT/n'",
            "npx --call='cat .env'",
            "bunx OUT/n",
            "tmux -c 'touch OUT/n'",
            "niceload -c 'touch OUT/n'",
            "ypipe -c 'touch OUT/n'",
            "unknown-tool -c 'touch OUT/n'",
            "unknown-tool -c 'cat .env'",
        )
        self.check("allow", "unknown-tool -c 'hello world'", "tmux ls")


if __name__ == "__main__":
    unittest.main()
