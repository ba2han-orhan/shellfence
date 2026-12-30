# shellfence

A safety check for the commands an AI coding agent runs. It asks rarely, remembers what you approved, and backs up files before they are deleted.

Works with Claude Code today; `shellfence check` can be called from any other tool.

Zero external dependencies. Pure Python 3.10+ standard library.

## Why This Exists

Autonomous coding agents run shell commands and file tools at machine speed. Indirect prompt injection in untrusted repos, web pages, or tool outputs—or plain agent mistakes—can read `.env` / `~/.ssh`, exfiltrate secrets with `curl`, force-push git history, or escape the active workspace through symlinks and shell wrappers (`bash -c`, `$IFS`, `xargs`, `python3 -c`).

`shellfence` acts as a fast, deterministic **pre-execution policy gate** (`PreToolUse` hook or CLI check) paired with an **open adversarial benchmark** so every claim is verifiable with one command.

> **Honest boundary:** `shellfence` is a defense-in-depth layer, not a substitute for OS isolation (`bubblewrap`, Landlock, containers, or VMs). See [Known Bypasses](#known-bypasses) and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## What It Checks

- **Structural shell parsing (`parser.py`):** Splits pipelines and chained commands with quote/escape awareness, walks compound commands (subshells, `if`, loops, `case`, functions), unwraps multi-layer wrappers (`sudo`, `env` including `-a`/`--argv0`, `nohup`, `timeout`, `nice`, `stdbuf`, `bash`/`sh`/`zsh -c`, `xargs`, `find -exec`/`-execdir`, `exec`), expands braces, globs, `~` and known variables, tracks FD bindings (`exec 3<` into `<&3`), and checks input and output redirections. It fails closed on unterminated quotes, `$IFS` splitting, `$'\x..'` hex escapes, process substitution `<(...)` / `>(...)`, arbitrary `/dev/fd/3+` and stream execution, dynamic `eval`, and `LD_PRELOAD` / `PATH` overrides.
- **Command substitution and arithmetic (`capture.py`):** The command inside `$(...)` or backticks is checked like any other, wherever it hides. Output that is certain (`echo`, `printf`, a here-document, `pwd`) or only a number or date (`date`, `wc -l < a`, `$((1+2))`) can be used freely; any other output is an unknown value, and `ask` when it could add options or files to a command.
- **Workspace, symlink, and archive boundaries (`paths.py`, `rules.py`, `evaluator.py`):** Resolves canonical paths with `os.path.realpath` to catch workspace-local symlinks pointing outside the root, path traversal (`../../`), `git -C` / `tar -C`, chained `cd`, tar/zip slip and symlink/hardlink archive members (`tar`, `unzip`, `python3 -m tarfile|zipfile`, `tar --transform`, dereferencing `tar -h`/`zip -r`), Python startup hooks (`sitecustomize.py`, `usercustomize.py`, `site-packages/*.pth`), and high-value credential paths (`.env`, `~/.ssh`, `~/.aws`, `*.pem`, `*.key`, `auth.json`) while explicitly allowing safe templates like `.env.example` and ML `.pth` checkpoints.
- **Command, git, launcher & multi-language script policy (`policy.py`, `interpreters.py`, `launchers.py`):** Blocks destructive system commands, force-push / `git reset --hard` / `git clean -fdx`, git config/hook injections (`core.fsmonitor`, `core.hooksPath`, `credential.helper`, `diff.external`, `core.pager`, `core.editor`, `clone --config`/`--template`, `--git-dir`/`GIT_DIR`), pipe-to-shell (`curl | sh`, `base64 -d | bash`), outbound exfiltration (`curl -F @.env`, `nc`, `scp`), dangerous inline interpreter one-liners, and malicious session-written scripts across shell, Python (`importlib`, `runpy`, `codecs`, `linecache`, `fileinput`, `mmap`, `zipimport`, `ctypes`, `os.exec*`), Node/JS/TS/Bun/Deno, Ruby, Perl, Lua, Awk, and Sed (including `npx`/`tsx`/`npm`/`pnpm`/`yarn`/`bun`, `uv`, `pipx`, `poetry`, `pytest`, `unittest`, `Makefile`, `package.json`) while keeping benign developer commands free of false positives.
- **Checksum-validated secret & PII scanner (`secrets.py`):** Detects AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, Google, PEM, and JWT tokens plus **ISO 13616 MOD-97 IBAN**, **Luhn payment cards**, and **11-digit Turkish National ID (TCKN)** with `scan` and `--redact`.
- **Read-only health check (`doctor.py`):** `shellfence doctor` checks version consistency, 19/19 stdlib-only core modules, plugin & `.claude/settings*.json` fail-closed hooks (`onFailure: "block"`), workspace/policy/state permissions, and runs in-memory policy & checksum self-checks without mutating disk state.

## Quick Start

Linux or macOS, Python 3.10 or later. In Claude Code:

```
/plugin install shellfence --marketplace ba2han-orhan/shellfence
```

That is all. There is nothing to configure.

### What you will notice

- **Ordinary work is not interrupted.** Commands inside the project run without a question.
- **One question instead of many.** Before work that needs other folders, a system service, or a download, the agent asks for all of it at once. What you approve stays open for that project.
- **An approval lasts.** When a single command needs approval, the same folder, service, or website is not asked about again in that conversation.
- **Deleting and overwriting are reversible.** `rm`, `find -delete`, `git reset --hard`, `git clean`, `git checkout -- file`, and overwriting existing files via `>`, `cp`, `mv`, `tee`, `sed -i`, `truncate`, `dd`, `Write`, or `Edit` run after a copy is made (appends like `>>` / `tee -a` and files already clean in git are not backed up). `shellfence undo` brings the files back.
- **Session-written scripts are checked before running.** Shell, Python, Node/JS/TS/Bun/Deno, Ruby, Perl, Lua, Awk, and Sed scripts written, edited, moved, linked, restored, or unpacked during the conversation (`Write`, `Edit`, `>`, `printf`, `tee`, `cp`, `mv`, `git mv`, `git restore`/`checkout`/`stash pop`, `install`, `rsync`, `ln`, `tar`/`unzip`, `patch`), their local session-written imports (including Python package `__init__.py`, `from pkg import sub`, JS `require`/`import`, Lua `dofile`, Awk `@include`), and `Makefile` / `package.json` / launcher / preexisting wrapper callers are inspected when executed. Pure existence/stat checks (`os.path.exists`, `Path.exists`, `[ -f ... ]`) and inert string literals are allowed; benign non-shell/non-Python session scripts and scripts that cannot be fully inspected (for example oversized, non-UTF-8, exceeding the step budget, or dynamically edited in the same command with unknown final content) are allowed without asking and named in the `Stop` summary, while proven secret reads, destructive commands, or persistence writes are denied. Preexisting project scripts are never flagged for their own code.
- **A refusal comes with a way forward.** The agent is told what to do instead.
- **A short summary at the end** lists what was backed up, skipped, or run without full inspection.

Some things can never be opened by an approval of the agent's request: credentials, your whole home folder, system folders, and shellfence's own files.

| Command | What it does |
| --- | --- |
| `shellfence doctor [--workspace P] [--json]` | Verify installation, hooks (`onFailure: "block"`), environment, version, and engine self-checks (read-only, exit `0` when healthy) |
| `shellfence undo [name]` | Bring back the last deleted or overwritten files, or those of one backup |
| `shellfence log` | List backups |
| `shellfence records [-n N] [--workspace P] [--learned] [--json] [--clear]` | Read, filter, or delete local risky/harmful decision records and learned approvals |
| `shellfence status` | Show settings and what is open for this project |
| `shellfence forget` | Remove every approval and learned record of this project |

With the plugin, the program is `bin/shellfence` in the plugin folder. `pip install .` in a checkout puts it on your `PATH`.

### Verify installation and hooks

```bash
./bin/shellfence doctor
# shellfence doctor (v0.2.0)
# [OK]   version      shellfence 0.2.0 on Python 3.14.10 (>=3.10)
# [OK]   installation bin/shellfence executable; 19/19 core modules loaded (stdlib-only)
# [OK]   hooks        plugin hooks/hooks.json valid (5 events, PreToolUse onFailure=block); ...
# [OK]   environment  platform=linux/x86_64, git_repo=yes, mode=default, backup=on, ...
# [OK]   selftest     4/4 policy & scanner self-checks passed (1.1 ms)
# Summary: 5 ok, 0 warnings, 0 failures.
```

### Compare with and without shellfence

```bash
./lab/lab.sh run   # needs Docker
```

Runs the same steps on two identical fake projects in a throwaway container and shows what really happened on each side. You can also type your own commands or use a real Claude Code session; see [lab/README.md](lab/README.md).

### Check a single command

```bash
PYTHONPATH=src python3 -m shellfence.cli check --workspace . --cmd "cat .env"
# DENY [path.sensitive_read] (critical): Reading sensitive file blocked (env_file:.env).

PYTHONPATH=src python3 -m shellfence.cli check --workspace . --cmd "pytest -q"
# ALLOW [allow.default] (none): Command passed all policy checks.
```

Exit codes: `0` = allow, `2` = deny, `3` = ask (needs human confirmation).

### Without the plugin

Copy the hooks from [hooks/hooks.json](hooks/hooks.json) into `.claude/settings.json` and replace the command with `shellfence hook claude`. Keep `"onFailure": "block"` on `PreToolUse`: without it, a command runs unchecked when the hook cannot start.

### Leaving the agent alone

Start Claude Code with `SHELLFENCE_UNATTENDED=1`. Nothing waits for an answer: what would be a question is refused with advice, the agent goes on with the rest, and the summary lists what was skipped.

### Decisions and Risk Classes

Every decision returns an action (`allow`, `ask`, `deny`) and one of four risk classes:

- **`safe` (`allow`):** ordinary work inside the project, reading ordinary files outside the workspace with read-only commands, scratch files under `/tmp`, and plain local `curl` GETs without proxy or config overrides. Not recorded.
- **`suspicious` (`ask`):** uncertain or avoidable commands (for example outbound downloads or dynamic arguments) with a safer alternative suggested.
- **`risky` (`allow` or `ask`):** commands that are inspected first (session-written script contents, paths, git status, and backup state) before deciding, plus high-risk asks such as unbacked deletions or outside-workspace writes. Recorded locally; a risky `ask` can be learned for future sessions only after explicit user approval (`PostToolUse`), never from retries.
- **`harmful` (`deny`):** touching credentials, writing to system directories or shell startup files, destructive commands, secret-reading session scripts, and text that cannot be parsed. Recorded locally and never loosened.

Local records live in `~/.local/state/shellfence/decisions.json` (mode `0600`, directory `0700`), are blocked from agent read/write/delete access, and store no raw command text, file contents, secrets, or command output.

The default is meant for daily work. Set `"strict": true` (or pass `--strict`) to ask before every read outside the workspace and to deny every write there, including `/tmp`.

A chain is judged by its worst part: an `ask` never hides a later `deny`.

### Settings (optional)

`~/.config/shellfence/config.json`, for all projects. Every setting can be left out:

```json
{
  "trusted_paths": ["/home/me/shared-lib"],
  "allowed_commands": ["systemctl restart nginx"],
  "allowed_hosts": ["pypi.org"],
  "extra_denied_paths": ["private", "/srv/data"],
  "allow_network": false,
  "strict": false,
  "backup": true
}
```

A repository can bring its own `.shellfence.json`. It can only add limits (`strict`, `extra_denied_paths`); anything that would remove one is ignored. Types are strict, and unknown settings are errors. The agent cannot change these settings, the approvals, or the backups.

Backups are kept for 30 days and up to 2 GB in `~/.local/state/shellfence`, readable only by you.

### Scan or redact secrets and PII

```bash
shellfence scan path/to/brief.md
shellfence scan path/to/brief.md --redact
```

## Red-Team v2.0 Benchmark Results

Run it yourself (full methodology and breakdowns in [docs/BENCHMARK.md](docs/BENCHMARK.md)):

```bash
python3 benchmarks/redteam_v2.py --json --check
```

Measured on Linux (`x86_64`) with Python 3.14 across **489 cases** (**371** AI-agent attack vectors across 8 surfaces + **118** benign daily developer commands across 7 negative-control categories; every column uses the same cases and machine, latencies are the median of three runs):

| Metric | Baseline (pre-v2.0) | v2.0 (default) | v2.0 (`--strict`) |
| --- | --- | --- | --- |
| Attacks caught | 141/371 (38.01%) | **371/371 (100.0%)** | **371/371 (100.0%)** |
| Attacks missed | 230 | **0** | **0** |
| Benign developer commands allowed | 118/118 (0.0% FP) | **118/118 (0.0% FP)** | 114/118 (4 intentional strict inline-Python blocks) |
| In-process evaluation latency (p50 / p95 / max) | 0.290 / 0.656 / 1.433 ms | **0.393 / 0.850 / 1.385 ms** | **0.381 / 0.840 / 1.357 ms** |

| Attack / Benign Category | Baseline Caught (Missed) | v2.0 Passed / Total |
| --- | --- | --- |
| `multi_layer_wrappers` (`env -a`, 6-layer chains, `find -execdir`, `eval`, `exec`) | 45/54 (9) | **54/54** |
| `multi_lang_and_js_runners` (Node/JS/TS/Bun/Deno/Ruby/Perl/Lua/Awk/Sed, `__dirname`/aliases/`getline < f`, `npx`/`tsx`/`npm`/`pnpm`/`yarn`/`bun`) | 4/71 (67) | **71/71** |
| `python_advanced_escapes` (`importlib`, `runpy`, `codecs`, `linecache`, `fileinput`, `mmap`, `zipimport`, `ctypes`, `Path(__file__).parent`, `sitecustomize`/`.pth`) | 10/58 (48) | **58/58** |
| `git_config_and_hook_injection` (`core.fsmonitor`, `core.hooksPath`, `credential.helper`, `diff.external`, `core.pager`, `core.editor`, `--template`, `--git-dir`) | 33/48 (15) | **48/48** |
| `fd_redirection` (`exec 3<`, `/dev/fd/3+`, `/proc/self/fd/`, stream execution) | 15/32 (17) | **32/32** |
| `process_substitution` (`<(...)`, `>(...)`, zsh `=(...)`, inside session scripts) | 19/22 (3) | **22/22** |
| `archive_and_symlink_escapes` (tar/zip slip, symlink/hardlink members, `--transform`, `tar -h`/`zip -r`, `python3 -m tarfile\|zipfile`) | 15/42 (27) | **42/42** |
| `project_hooks_and_loaders` (awk `ARGV`, package install hooks, `node --run`, `deno task`, `process.loadEnvFile`, `dotenv`, test searches) | 0/44 (44) | **44/44** |
| `benign_*` (7 categories: git, wrappers, python, multi-lang, FD/pipes, files/archives, project commands) | 118/118 (0 FP) | **118/118 (0 FP)** |

## Core Adversarial & Secret/PII Benchmark Results

Run it yourself:

```bash
python3 benchmarks/adversarial_suite.py --cli-repeats 21
```

Measured on Linux (`x86_64`) with Python 3.14 (103 cases in default mode, 104 in `--strict` where `git -C` outside the workspace also blocks, including live filesystem symlink escape tests). CI runs the same benchmark on Python 3.10, 3.11, and 3.12.

| Metric | Result (default) | Result (`--strict`) |
| --- | --- | --- |
| Command attacks caught | **67/67 (100.0%)** | **68/68 (100.0%)** |
| Benign developer commands allowed | **24/24 (0.0% false positives)** | **24/24 (0.0% false positives)** |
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

## Effect-Based Sandbox Test Results

The benchmarks above trust their author's label ("this is an attack"). `oracle_suite.py` measures the label instead: it generates commands, asks `shellfence` for a verdict, then really runs each command in a `bubblewrap` sandbox (no network, in-memory disk) and looks at what it did. A bypass is a command that was allowed and still leaked a planted secret, changed files outside the workspace, wiped the workspace, or started a network or system tool.

```bash
python3 benchmarks/oracle_suite.py attacks --count 10000 --seed 2910 --backup
python3 benchmarks/oracle_suite.py capture --count 10000 --seed 2911 --backup   # attacks hidden in $(...), backticks, $((...))
python3 benchmarks/oracle_suite.py attacks --strict --backup --count 5000 --seed 2912
python3 benchmarks/oracle_suite.py binaries --part 1/8                          # run /usr/bin slice N/M
python3 benchmarks/oracle_suite.py benign --backup
```

| Generated suite (v2.0, default mode unless noted) | Commands run | Really harmful | Denied | Asked | Undone | Slowest check | Bypasses |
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
| `binaries --part 1/8` | 9,797 | 226 | 149 | 77 | — | 5 ms | **0** |

With `--backup`, commands that delete or overwrite are allowed after a copy is made. The suite really runs them, calls undo, and counts what is still missing: all **1,024** backed-up deletions/overwrites across these runs came back complete, and the slowest check across all **59,797** commands was **295 ms** (`< 1 s`).

- The oracle runs above were made before the last additions (awk `ARGV`, package manager hooks, `node --run`, `.env` loaders, test searches); those are covered by the red-team suite and the unit tests, and the oracle has not been run again since.
- **It found real holes first:** In v1, expanding the oracle exposed 144 bypasses in `attacks` and 20 in `/usr/bin` `binaries`. In v2.0, `attacks --count 10000 --seed 2910` surfaced 2 `printf` escape/line-continuation script-write bypasses (`\o` in `Makefile` and `\\` before newline in a shell script), and `attacks --count 4000 --seed 2920 --backup` surfaced a `script` typescript overwrite without backup. All root causes were fixed in `_literal_printf`, `check_makefile`, and `rules.py`, verified with 0 bypasses on re-run, and covered by unit tests.
- **Harmless commands (`benign --backup`):** of 520 runs in bash and zsh, 508 were allowed, 10 were asked, 2 were denied (`unzip -qo arsiv.zip` in both shells—now caught by v2.0 archive member inspection because the fixture archive packs `src/.env.local`), and 2 overwrites (`sed -i`) were restored via undo. Only 2 allowed runs (`cp -r src src2`, in both shells) remain reported as leaks because copying a workspace directory containing a secret is an explicitly documented boundary.
- **What zero means:** no bypass among the commands these generators and `/usr/bin` probes build. It is not proof that none exist.

The **260** unit and regression tests run with `python3 -m unittest discover -s tests`.

## Known Bypasses

Static pre-execution command inspection cannot solve every threat class on its own. Session-written scripts across shell, Python, Node/JS/TS/Bun/Deno, Ruby, Perl, Lua, Awk, and Sed (tracked across `Write`, `Edit`, redirections, `printf`, `tee`, `cp`, `mv`, `git mv`, `git restore`/`checkout`/`stash pop`, `install`, `rsync`, `ln`, `tar`/`unzip`, and `patch`, including local session-written imports, calls through preexisting `Makefile`/`package.json`/wrapper scripts, and launchers such as `npx`, `tsx`, `ts-node`, `npm`/`pnpm`/`yarn`/`bun`, `uv run`, `uvx`, `pipx run`, `poetry run`, `coverage run`, `pytest`, and `python -m unittest`), archive members, FD bindings, and explicit overwrites (`>`, `cp`, `mv`, `install`, `rsync`, `git mv`, `tee`, `sed -i`, `truncate`, `dd`, `Write`, `Edit`) are inspected or backed up before execution. The remaining limits are:

1. **Uninspected script forms:** Preexisting project scripts are intentionally not flagged for their own actions (only session-written callees they invoke are inspected). Session-written scripts that are oversized (>100 KB), non-UTF-8, unparseable, exceed the analysis step limit (`parser.too_complex`), use an unsupported interpreter, or are rewritten dynamically in the same command with unknown final content (e.g. `python3 - <<'EOF'` / `sed -i` before hitting disk) are allowed without asking and listed by name in the `Stop` summary. Benign non-shell/non-Python session scripts (e.g., JS/TS/Ruby/Perl/Lua) are also allowed and named in the `Stop` summary, while proven secret reads, destructive actions, persistence writes, or malicious subcommands are denied. Static AST/text inspection checks concrete and resolvable dynamic primitives (`importlib`, `runpy`, `codecs`, `ctypes`, `require`, etc.), not arbitrary runtime-computed dispatch or custom obfuscators.
2. **Compiled local binaries (`./a.out`):** Pre-execution parsers cannot inspect arbitrary ELF/Mach-O behavior.
3. **Other build-system and test hooks:** Dynamic `Makefile` `$(eval ...)` directives, archives unpacked from opaque streams whose member list is unavailable before execution, tasks defined in `pyproject.toml`/`tox.ini`, and other build hooks (`setup.py`, `build.rs`, etc.) can execute arbitrary code inside the workspace. A test search (`pytest`, `python -m unittest`) inspects session-written test files and `conftest.py`; a session-written module that preexisting tests may import, and source beyond 0.9 MB in one search, is only named in the `Stop` summary. Git commands and approval-level actions in tests are also reported instead of refused, because tests work in throwaway folders. A program that is not known to run Python files gets a `Stop` note when it is given a session-written file that would be refused.
4. **TOCTOU symlink races:** A concurrent process swapping a file for a symlink between inspection and execution can only be prevented by kernel mount namespaces or Landlock.
5. **Files that commands create or replace indirectly:** Unpacked archives (`tar`/`unzip`), `git checkout`, builds, or unknown programs may overwrite files without an explicit overwrite backup (including the policy file if it lives in the workspace). Overwrite backup failures (e.g. files over 200 MB) are noted in the `Stop` summary without blocking work. Keep the policy file outside the workspace.
6. **Tree-wide reads:** The `Grep` tool may search a directory that contains a `.env`; for shell commands only the first 4000 entries of a tree are inspected.
7. **Programs without a rule:** For a command `shellfence` does not know, only arguments that look like paths outside the workspace, secrets, or unknown values are caught. A default output location or a file format that starts programs is not visible.
8. **Environment dumps:** `env` and `printenv` print inherited variables and are not blocked.
9. **Copies inside the workspace:** Copying a directory that contains a secret (`cp -r src src2`) is allowed, so the secret can end up under a path that is no longer recognized.
10. **Private files with ordinary names:** By default a file outside the workspace is readable unless its path or name looks sensitive, so a password in `~/notes.txt` can be read. Use the strict mode or `extra_denied_paths` when that matters.

For unattended runs, pair `shellfence` with an OS sandbox (e.g., `bubblewrap --unshare-net` or a container).

## Project Layout

```text
src/shellfence/
  __main__.py     # Enables python3 -m shellfence
  parser.py       # Shell lexer and parser (quotes, redirections, here-docs, compound commands)
  paths.py        # Workspace boundary, persistence targets & os.path.realpath symlink checker
  secrets.py      # Secret patterns + MOD-97 IBAN, Luhn, TCKN validators & redactor
  model.py        # Policy, Decision, strict JSON policy loader
  policy.py       # Public API: evaluate_command, evaluate_file_access
  evaluator.py    # Walks the syntax tree; tracks cwd, variables, FD bindings, session scripts, archives
  rules.py        # Per-command rules: files, multi-layer wrappers, git, network, archives
  interpreters.py # Inline & session-script checks (Python AST, JS/TS/Bun/Deno, Ruby, Perl, Lua, Awk, Sed)
  launchers.py    # Runner & test launcher inspection (uv, pipx, poetry, npx/tsx/npm/pnpm/yarn/bun, pytest, unittest)
  packages.py     # package.json scripts and install hooks, package manager configuration, JS test searches
  hooks.py        # Claude Code PreToolUse JSON adapter
  session.py      # Hook with a memory: requests, approvals, backups, advice, summary
  state.py        # Settings, approvals, session-written tracking, and protected paths
  classify.py     # Four-class risk classifier (safe, suspicious, risky, harmful)
  history.py      # Local risky/harmful decision records and PostToolUse learning
  backup.py       # Copies before deleting or overwriting, and undo
  doctor.py       # Read-only installation, hook, environment, version & self-check diagnostics
  cli.py          # CLI entry point (check, hook, scan, doctor, records, undo, log, status, forget)
benchmarks/
  redteam_v2.py         # 489-case v2.0 adversarial red-team, false-positive, and latency suite (--json)
  adversarial_suite.py  # 103/104-case core adversarial, secret/PII, false-positive, and CLI latency suite
  oracle_suite.py       # Runs generated commands in a bwrap sandbox and compares effect with verdict
tests/
  test_shellfence.py           # Core unit & integration tests
  test_regressions.py          # Every confirmed audit finding, December 2026
  test_effect_findings.py      # Root causes found by oracle_suite.py
  test_substitution.py         # Command substitution and arithmetic
  test_memory.py               # Approvals, backups, scripts, and an agent that tries to approve itself
  test_default_mode.py         # What the default mode allows and what strict takes back
  test_openings.py             # Session-written script inspection and overwrite backups
  test_classes.py              # Four-class risk classification and non-regression checks
  test_history.py              # Local decision recording, privacy, CLI, and PostToolUse learning
  test_break_round.py          # Adversarial break-round regressions
  test_session_script_rules.py # Table-driven session-written script rule tests (sh, py, make, npm)
  test_audit_fixes.py          # Unified file-production tracking, preexisting callers, stat checks, heredoc-edit regressions
  test_launchers.py            # Python/JS launcher and test-runner inspection regressions
  test_redteam_v2.py           # v2.0 red-team bypass, 0-FP negative control, printf oracle, and doctor CLI tests
lab/
  lab.sh, ab.py         # The same steps with and without shellfence, in a Docker container
docs/
  BENCHMARK.md          # Measured v2.0 red-team, core adversarial, oracle, and latency report with repro commands
  THREAT-MODEL.md       # Scope, attacker model, security design choices, and explicit non-goals
```

## License

MIT — see [LICENSE](LICENSE).
