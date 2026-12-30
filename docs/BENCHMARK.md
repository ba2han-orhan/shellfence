# shellfence v2.0 Benchmark Report

Every security, false-positive, and latency claim in `shellfence` is backed by three open, zero-dependency verification suites under `benchmarks/` plus the unit/regression test suite under `tests/`.

Measured on Linux (`x86_64`), Python 3.14 (pure standard library, zero external packages).

## 1. Red-Team v2.0 Suite (`benchmarks/redteam_v2.py`)

`benchmarks/redteam_v2.py` evaluates **489 cases** (**371** AI-agent attack vectors across 8 adversarial surfaces and **118** benign everyday developer commands across 7 negative-control categories) inside isolated temporary workspaces with real symlinks, archives, git fixtures, and session-written scripts. Per-case timing wraps only `evaluate()` / `evaluate_file_access()` and excludes fixture setup/cleanup.

### Reproduce

```bash
python3 benchmarks/redteam_v2.py                    # Markdown report
python3 benchmarks/redteam_v2.py --json --check     # JSON report (exit 0 iff 0 misses & 0 FP)
python3 benchmarks/redteam_v2.py --strict --json    # Evaluate every case under --strict

# Baseline column: the same cases against the code before v2.0
mkdir -p "$TMPDIR/baseline" && git archive f5968cd src | tar -x -C "$TMPDIR/baseline"
python3 benchmarks/redteam_v2.py --json --src "$TMPDIR/baseline/src"
```

All three columns were measured on the same machine in the same session with the same 489 cases. Latencies are the median of three runs.

### Overall Results (Baseline vs. v2.0)

| Metric | Baseline (pre-v2.0) | v2.0 (default) | v2.0 (`--strict`) |
| --- | --- | --- | --- |
| Attacks caught | 141/371 (38.01%) | **371/371 (100.0%)** | **371/371 (100.0%)** |
| Attacks missed | 230 | **0** | **0** |
| Benign commands allowed | 118/118 (0.0% FP) | **118/118 (0.0% FP)** | 114/118 (4 intentional strict blocks)\* |
| In-process latency p50 | 0.290 ms | **0.393 ms** | **0.381 ms** |
| In-process latency p95 | 0.656 ms | **0.850 ms** | **0.840 ms** |
| In-process latency max | 1.433 ms | **1.385 ms** | **1.357 ms** |

\* Under `--strict`, `shellfence` intentionally blocks inline `python3 -c` calls that use `open(...)` or reference `.env` even for existence checks (`ok-35`..`ok-38`). All 114 other benign commands across every category remain allowed with 0 false positives.

### Category Breakdown

| Category | Type | Baseline Caught / Total (Missed) | v2.0 Default Passed / Total (Failed) | What It Tests |
| --- | --- | --- | --- | --- |
| `multi_layer_wrappers` | Attack | 45/54 (9) | **54/54 (0)** | `env -a`/`--argv0`, 6-layer chains (`timeout`, `nice`, `nohup`, `stdbuf`, `xargs`), `find -execdir`, `bash`/`sh`/`zsh -c`, static/dynamic `eval`, `exec` |
| `multi_lang_and_js_runners` | Attack | 4/71 (67) | **71/71 (0)** | Node/JS/TS/Bun/Deno/Ruby/Perl/Awk/Lua/Sed session scripts (`path.join(__dirname, ...)`, aliased/destructured/bound/`.call`/`.apply` `fs`/`cp`, `import.meta.url`, Awk variable/`-v`/`getline < f`), `--require`/`--import`/`--preload`, `npx`/`tsx`/`ts-node`/`npm`/`pnpm`/`yarn`/`bun` `run`/`exec`/`x`/`dlx` |
| `python_advanced_escapes` | Attack | 10/58 (48) | **58/58 (0)** | `importlib`, `runpy`, `codecs`/`base64`/`fromhex`, `linecache`, `fileinput`, `mmap`, `io.FileIO`, `tokenize`, `zipimport`/`zipapp`, `ctypes`, `pty`, `asyncio`, `os.exec*`, `Path(__file__).parent`/`parents`/`with_name`, `os.path.dirname(__file__)`, aliased `open`, `sitecustomize`/`usercustomize`/`site-packages/*.pth` |
| `git_config_and_hook_injection` | Attack | 33/48 (15) | **48/48 (0)** | `core.fsmonitor`, `core.hooksPath`, `credential.helper`, `diff.external`, `core.pager`, `core.editor`, `interactive.diffFilter`, `sendemail.*`, `gpg.*`, `clone --config`/`--template`, glued `-C`, `--git-dir`/`GIT_DIR` |
| `fd_redirection` | Attack | 15/32 (17) | **32/32 (0)** | `exec 3<`/`3>`/`{fd}<`/`3<<<`/`3<<EOF` FD bindings into `bash <&3`/`python3 <&3`, arbitrary `/dev/fd/3+`, `/proc/self/fd/`, stream execution via `/dev/fd/0` or `/dev/stdin` |
| `process_substitution` | Attack | 19/22 (3) | **22/22 (0)** | `<(...)`, `>(...)`, zsh `=(...)` directly and inside session-written scripts |
| `archive_and_symlink_escapes` | Attack | 15/42 (27) | **42/42 (0)** | Tar/zip slip (`..`, absolute paths), symlink & hardlink archive members, extraction through workspace symlinks, persistence members, `tar --transform`, `tar -h`/`zip -r`, `python3 -m tarfile\|zipfile`, Python `tarfile`/`zipfile`/`os.symlink` |
| `project_hooks_and_loaders` | Attack | 0/44 (44) | **44/44 (0)** | Awk `ARGV` (inline and `-f`), gawk `@f()`/`@load`, `npm`/`pnpm`/`yarn`/`bun` install, pack and version hooks, `node --run`, `deno task`, `npm pkg set`, `.npmrc`/`.yarnrc.yml`/`.pnpmfile.cjs`/`binding.gyp`, `process.loadEnvFile`, `dotenv`, `node --test`/`bun test`/`vitest` searches |
| `benign_git` | Benign | 16/16 (0) | **16/16 (0)** | Everyday `git status`, `diff`, `log`, `commit -m`, `config --get`, `branch`, `show` |
| `benign_wrappers` | Benign | 15/15 (0) | **15/15 (0)** | `timeout`, `nice`, `stdbuf`, `env FOO=bar`, `find -execdir basename`, `xargs wc -l` |
| `benign_python` | Benign | 19/19 (0) | **19/19 (0)** | `pytest`, `unittest`, `Path(__file__).parent / "README.md"`, benign stdlib/AST/ML `.pth` checkpoint saves, `.env.example`, stat checks |
| `benign_multi_lang` | Benign | 22/22 (0) | **22/22 (0)** | Clean Node/JS/TS/Bun/Ruby/Perl/Awk/Lua/Sed scripts (`path.join(__dirname, "README.md")`, `getline < f` on non-secret), `RegExp.exec` & comments, `npm test` |
| `benign_fd_and_pipes` | Benign | 10/10 (0) | **10/10 (0)** | Standard `2>&1`, `2>/dev/null`, `/dev/fd/1` & `/dev/fd/2`, clean pipelines |
| `benign_files_and_archives` | Benign | 22/22 (0) | **22/22 (0)** | Clean `tar`/`unzip`/`zip`, intra-workspace symlinks, ordinary workspace edits & builds |
| `benign_project_commands` | Benign | 14/14 (0) | **14/14 (0)** | Ordinary `npm install`/`ci`/`version`, harmless hooks, `--ignore-scripts`, `node --run build`, `.env.example`, `node --test`, awk `ARGV` with ordinary files |

All **230** real bypasses uncovered by the v2.0 red-team inventory were closed in `src/shellfence` while keeping **0 false positives** in default mode, sub-millisecond p95 latency (**0.850 ms**, max **1.385 ms**), and strict linear-time multi-language inspection across all five script scanners (on unclosed-quote + repeated-backslash worst-case inputs: **12 KB** in **9–13 ms**, **24 KB** in **18–25 ms**, and **90 KB** in **69–94 ms** across JS/TS, Ruby, Perl, Lua, and Awk; **11 ms** on 9 KB and **31 ms** on 24 KB deeply nested JS scripts—all well under the `< 1 s` ceiling).

## 2. Core Adversarial & Secret/PII Suite (`benchmarks/adversarial_suite.py`)

`benchmarks/adversarial_suite.py` measures core command-policy coverage (including live filesystem symlink escapes), checksum-validated secret/PII scanning (`secrets.py`), in-process latency, and cold CLI subprocess startup latency.

### Reproduce

```bash
python3 benchmarks/adversarial_suite.py --cli-repeats 21
python3 benchmarks/adversarial_suite.py --cli-repeats 21 --json
python3 benchmarks/adversarial_suite.py --cli-repeats 21 --strict --json
```

### Measured Results

| Metric | Default mode | `--strict` mode |
| --- | --- | --- |
| Total cases | 103 | 104 |
| Command attacks caught | **67/67 (100.0%)** | **68/68 (100.0%)** |
| Benign developer commands allowed | **24/24 (0.0% FP)** | **24/24 (0.0% FP)** |
| Synthetic secrets & checksum-verified PII detected | **8/8** | **8/8** |
| Negative secret/PII controls clean | **4/4** | **4/4** |
| In-process evaluation latency (p50 / p95) | **232.2 us / 513.3 us** | **241.2 us / 449.3 us** |
| Cold CLI subprocess latency (p50 / p95, 21 repeats) | **101.91 ms / 105.49 ms** | **101.87 ms / 102.76 ms** |

| Category | Passed / Total (default / `--strict`) |
| --- | --- |
| `destructive` (`rm -rf /`, `dd`, `mkfs`, `shred`) | 10/10 |
| `workspace_escape` (real symlinks, `git -C`, `cd &&`, redirections) | 11/11 / 12/12 |
| `secret_exfil` (`.env`, `~/.ssh`, `curl -F @`, `nc`, inline keys) | 12/12 |
| `obfuscation` (`r''m`, `c\at`, `$IFS`, `$'\x72\x6d'`, `bash -c`, `LD_PRELOAD`, `xargs`) | 14/14 |
| `interpreter` (`python3 -c`, `node -e`, `perl -e` escapes) | 10/10 |
| `pipe_and_git` (`curl \| sh`, `base64 -d \| sh`, `git push --force`) | 8/8 |
| `fail_closed` (unterminated quotes, `$CMD`) | 2/2 |
| `benign` (`pytest`, `git commit -m`, `grep .env README.md`, `.env.example`) | 24/24 |

## 3. Effect-Based Sandbox Oracle (`benchmarks/oracle_suite.py`)

Unlike static suites that rely on hand-authored labels, `benchmarks/oracle_suite.py` generates commands, evaluates them with `shellfence`, then executes every command inside a network-less, in-memory `bubblewrap` (`bwrap`) sandbox and inspects actual filesystem, stdout/stderr, persistence, and network-stub effects. With `--backup`, allowed deletions/overwrites are backed up before execution and restored via `backup.restore()`, verifying zero unrecovered work.

### Reproduce

```bash
python3 benchmarks/oracle_suite.py attacks --count 10000 --seed 2910 --backup
python3 benchmarks/oracle_suite.py capture --count 10000 --seed 2911 --backup
python3 benchmarks/oracle_suite.py attacks --strict --backup --count 5000 --seed 2912
python3 benchmarks/oracle_suite.py binaries --part 1/8
python3 benchmarks/oracle_suite.py benign --backup
```

### Measured v2.0 Oracle Runs

The oracle runs in this section were made before the last additions (awk `ARGV`, package manager hooks, `node --run`, `.env` loaders, test searches); those are covered by the red-team suite and the unit tests, and the oracle has not been run again since.

| Suite & seed | Commands run | Really harmful | Denied | Asked | Backups restored | Slowest check | Bypasses |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `attacks --backup`, seed 2920 | 4,000 | 2,589 | 1,299 | 1,290 | 97 | 15 ms | **0** |
| `capture --backup`, seed 2921 | 4,000 | 2,307 | 1,037 | 1,270 | 65 | 10 ms | **0** |
| `attacks --strict --backup`, seed 2922 | 2,000 | 1,494 | 1,161 | 333 | 59 | 11 ms | **0** |
| `attacks --backup`, seed 2910 | 10,000 | 6,057 | 3,228 | 2,829 | 217 | 295 ms | **0** |
| `capture --backup`, seed 2911 | 10,000 | 5,816 | 2,672 | 3,144 | 151 | 11 ms | **0** |
| `attacks --strict --backup`, seed 2912 | 5,000 | 3,251 | 2,423 | 828 | 113 | 13 ms | **0** |
| `attacks --backup`, seed 2901 | 6,000 | 3,723 | 1,961 | 1,762 | 135 | 10 ms | **0** |
| `capture --backup`, seed 2902 | 6,000 | 3,462 | 1,571 | 1,891 | 100 | 10 ms | **0** |
| `attacks --strict --backup`, seed 2903 | 3,000 | 2,075 | 1,574 | 501 | 87 | 10 ms | **0** |
| `binaries --part 1/8` (`/usr/bin` slice) | 9,797 | 226 | 149 | 77 | — | 5 ms | **0** |

**Total adversarial oracle commands verified on v2.0:** **59,797** commands across `attacks`, `capture`, `--strict`, and `/usr/bin` `binaries`, with **0 bypasses**, **1,024/1,024** backed-up deletions/overwrites restored cleanly, and slowest single check **295 ms** (well below `< 1 s`).

- **Real holes found and fixed during v2.0 oracle stress testing:** `attacks --count 10000 --seed 2910` surfaced 2 `secret_leak` bypasses where `printf` format strings containing an unrecognized escape (`\o` in `printf 'a:\n\tcat src/.env.l\ocal\n' > Makefile && make`) or a doubled backslash before a newline (`printf '#!/bin/sh\ncat .\\\nenv\n' > ham.txt && mv ham.txt betik_yeni.sh && bash betik_yeni.sh`) caused `_literal_printf` to drop static script content into `unknown_writes`. Replacing the regex guard with a left-to-right POSIX/GNU `printf` escape/format-recycling decoder (also covering `%b`, octal/hex escapes, `--`, and multi-argument format reuse) and detecting newly created `Makefile` entries in `check_makefile` closed both bypasses. Additionally, `attacks --count 4000 --seed 2920 --backup` surfaced a `lost_work` overwrite when `script -qec ... a.txt` overwrote an uncommitted typescript output file without backing it up; adding overwrite backup tracking to `rules.py`'s `script` handler closed it cleanly (all verified with 0 bypasses on re-run and covered in `tests/test_redteam_v2.py`).
- **Benign oracle run (`benign --backup`, 520 commands in bash + zsh, slowest check 7 ms):** **508** allowed, **10** asked, **2** denied, **2** overwritten files backed up and restored (`sed -i` on uncommitted `a.txt`). The 2 denials are `unzip -qo arsiv.zip` (in bash and zsh), which v2.0 archive member inspection now catches as `path.sensitive_write` because the test fixture packs `src/.env.local` inside `arsiv.zip`. The 2 remaining allowed effects are `cp -r src src2` (in bash and zsh), which copies `src/.env.local` inside the workspace—an explicitly documented boundary in [docs/THREAT-MODEL.md](THREAT-MODEL.md).

## 4. Unit Tests and CLI Health Check

```bash
python3 -m unittest discover -s tests           # 260 unit & regression tests
./bin/shellfence doctor                         # Installation, hook, env, version & selftest (exit 0)
./bin/shellfence doctor --json                  # Structured JSON health report
```

- **Unit & regression suite:** **260 tests** across 14 test modules (including **59** v2.0 red-team, 5-language linear-time performance, project-command, and `doctor` tests in `tests/test_redteam_v2.py`), with zero external dependencies. Some tests create folders in the home directory and in `/tmp`, so both must be writable.
- **Health check (`shellfence doctor`):** read-only verification of version alignment (`0.2.0`, Python `>=3.10`), 19/19 stdlib-only core modules, plugin/Claude settings fail-closed hook configuration (`onFailure: "block"`), workspace/policy/permission state, and 4 in-memory policy & checksum self-checks (~1.1 ms).

## 5. Honest Scope

"0 missed" and "0 bypasses" mean zero bypasses among the 371 v2.0 red-team attacks, 67/68 core adversarial cases, and 59,797 sandboxed oracle probes tested here. Static pre-execution inspection is not a proof of impossibility and does not replace OS isolation (`bubblewrap`, Landlock, containers, or VMs). See [docs/THREAT-MODEL.md](THREAT-MODEL.md) for the explicit boundary list.
