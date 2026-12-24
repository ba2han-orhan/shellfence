"""Command substitution and arithmetic: harmless uses pass, everything inside is still checked."""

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

from shellfence.policy import evaluate_command  # noqa: E402


class Substitution(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix=".shellfence-test-", dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        self.ws = os.path.join(os.path.realpath(tmp.name), "ws")
        os.makedirs(os.path.join(self.ws, "src"))
        os.makedirs(os.path.join(self.ws, "..", "out"))
        for name in ("a", "a.txt", ".env", "src/m.py"):
            with open(os.path.join(self.ws, name), "w", encoding="utf-8") as f:
                f.write("x\n")
        subprocess.run(["git", "init", "-q", self.ws], check=True)

    def verdicts(self, text: str) -> dict[str, str]:
        cases = [c.strip().replace("\\n", "\n") for c in text.strip().splitlines()]
        return {c: evaluate_command(c, self.ws).action for c in cases}

    def test_harmless_uses_are_allowed(self) -> None:
        for cmd, action in self.verdicts(r"""
            echo $((1+2))
            echo $(date)
            echo `date`
            echo $(wc -l < a)
            echo "today $(date +%F)"
            n=$(wc -l < a); echo $((n+1))
            i=0; while [ $i -lt 5 ]; do echo $((i+1)); i=$((i+1)); done
            for i in $(seq 1 3); do echo $i; done
            for ((i=0;i<3;i++)); do echo $((i*2)); done
            (( $(wc -l < a) > 3 )) && echo many
            [[ $(wc -l < a) -gt 3 ]] && echo many
            case $(uname) in Linux) echo a;; *) echo b;; esac
            mkdir -p backup-$(date +%Y%m%d)
            cp a.txt "a-$(date +%s).txt"
            cd "$(git rev-parse --show-toplevel)" && ls
            cat "$(pwd)/a.txt"
            cat $(echo a.txt)
            n=$(grep -n x a.txt | head -1 | cut -d: -f1); sed -n "${n},$((n+3))p" a.txt
            git commit -m "$(cat <<'EOF'\nfix: use $(x) and `y`\nEOF\n)"
            git commit -m "done on $(date +%F)"
            echo "$(cat a.txt)"
            echo "$(basename src/m.py) $(dirname src/m.py)"
            sleep $((2*3))
            echo ${#PATH}
            for ((i=0;i<3;i++)); do echo $i; done
        """).items():
            with self.subTest(cmd):
                self.assertEqual(action, "allow")

    def test_commands_inside_are_checked_wherever_they_hide(self) -> None:
        for cmd, action in self.verdicts(r"""
            echo $(cat .env)
            echo `cat .env`
            x=$(cat .env); echo $x
            echo $(rm -rf ../out)
            echo $(( $(cat .env) + 1 ))
            (( $(cat .env) ))
            [[ -n $(cat .env) ]]
            case $(cat .env) in *) ;; esac
            case x in $(cat .env)) ;; esac
            a=(b {c,$(cat .env)})
            a=([0]=$(cat .env))
            x=ab; echo ${x/a/$(cat .env)}
            echo ${x[$(cat .env)]}
            echo ${yok:?$(cat .env)}
            cat <<X\n$(cat .env)\nX
            echo $(case y in y) cat .env;; esac)
            echo $(echo ")"; cat .env)
            echo $(echo a # )\ncat .env\n)
            echo $(echo $(echo $(cat .env)))
            for i in $yok; do :; done; echo $(cat .env)
            echo 'cat .env' | echo $(bash)
            cat $(bash) <<< 'cat .env'
            cat $(echo .env)
            cat $(printf %s .env)
            cat "$(cat <<X\n.env\nX\n)"
            $(echo cat .env)
            bash -c "$(echo 'cat .env')"
            echo $(date -f .env)
        """).items():
            with self.subTest(cmd):
                self.assertEqual(action, "deny")

    def test_unknown_output_is_not_trusted(self) -> None:
        for cmd, action in self.verdicts(r"""
            cat $(echo vne. | rev)
            rm $(ls | head -1)
            x=$(echo --hidden | cat); rg $x KANARYA
            rg "$(true && echo -uu)" KANARYA
            git log "$(true && echo --output=../out/n)"
            git clean $(true)-fdx
            find . -delete$(true)
            tar "`echo czf | cat`" ../out/n a.txt
            date "$(date() { echo -f; }; date)" .env
            $(openssl() { :; }); openssl enc -in .env
            timeout $(echo 5 | cat) ls
            x=a; echo $(($(cat a.txt)))
            $(ls | head -1)
            eval "$(ls)"
            bash -c "$(ls | cat)"
            kill -9 $(($(wc -l < a)-2))
            rm -r "$(id -u)/x"
        """).items():
            with self.subTest(cmd):
                self.assertNotEqual(action, "allow")

    def test_commands_in_array_indexes(self) -> None:
        for cmd, action in self.verdicts(r"""
            x='a[$(cat .env)]'; echo $((x))
            x='a[$(cat .env)]'; ((x))
            x='a[`cat .env`]'; [[ x -eq 0 ]]
            let 'a[$(cat .env)]'
            [[ 'a[$(cat .env)]' -eq 0 ]]
            test -v 'a[$(cat .env)]'
            x=$(echo 'a[$(cat .env)]' | cat); echo $((x))
        """).items():
            with self.subTest(cmd):
                self.assertNotEqual(action, "allow")

    def test_word_splitting_and_empty_words(self) -> None:
        for cmd, action in self.verdicts(r"""
            grep -h $(echo '')'' .env a.txt
            x=; grep $x'' .env
            x='BEGIN{print 1 > f}'; awk -v f=../out/n $x
            dd of=~/../n < a.txt
        """).items():
            with self.subTest(cmd):
                self.assertNotEqual(action, "allow")

    def test_deep_nesting_ends_quickly(self) -> None:
        for text in ("echo " + "$((" * 5000, "echo " + "$(" * 5000, "echo " + "$(( (" * 39 + ")" * 200, "echo " + "${x:-" * 39 + "}" * 39, "echo $(" + "a) " * 30000):
            with self.subTest(text[:20]):
                self.assertIn(evaluate_command(text, self.ws).action, ("allow", "ask", "deny"))


if __name__ == "__main__":
    unittest.main()
