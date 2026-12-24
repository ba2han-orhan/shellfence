# shellfence

Pre-execution security gate, secret/PII scanner, 104-case adversarial benchmark, and effect-based sandbox test for AI coding agents (Claude Code, Codex CLI, and custom tool loops).

Zero external dependencies. Pure Python 3.10+ standard library.

## Why This Exists

Autonomous coding agents run shell commands and file tools at machine speed. Indirect prompt injection in untrusted repos, web pages, or tool outputs—or plain agent mistakes—can read `.env` / `~/.ssh`, exfiltrate secrets with `curl`, force-push git history, or escape the active workspace through symlinks and shell wrappers (`bash -c`, `$IFS`, `xargs`, `python3 -c`).

`shellfence` acts as a fast, deterministic **pre-execution policy gate** (`PreToolUse` hook or CLI check) paired with an **open adversarial benchmark** so every claim is verifiable with one command.

> **Honest boundary:** `shellfence` is a defense-in-depth layer, not a substitute for OS isolation (`bubblewrap`, Landlock, containers, or VMs). See [Known Bypasses](#known-bypasses) and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## What It Checks

- **Structural shell parsing (`parser.py`):** Splits pipelines and chained commands with quote/escape awareness, walks compound commands (subshells, `if`, loops, `case`, functions), unwraps wrappers (`sudo`, `env`, `nohup`, `timeout`, `bash -c`, `xargs`, `find -exec`), expands braces, globs, `~` and known variables, and checks input and output redirections. It fails closed on unterminated quotes, `$IFS` splitting, `$'\x..'` hex escapes, process substitution, `eval`, and `LD_PRELOAD` / `PATH` overrides.
- **Command substitution and arithmetic (`capture.py`):** The command inside `$(...)` or backticks is checked like any other, wherever it hides. Output that is certain (`echo`, a here-document, `pwd`) or only a number or date (`date`, `wc -l < a`, `$((1+2))`) can be used freely; any other output is an unknown value, and `ask` when it could add options or files to a command.
- **Workspace and symlink boundaries (`paths.py`):** Resolves canonical paths with `os.path.realpath` to catch workspace-local symlinks pointing outside the root, path traversal (`../../`), `git -C` / `tar -C`, chained `cd`, and high-value credential paths (`.env`, `~/.ssh`, `~/.aws`, `*.pem`, `*.key`, `auth.json`) while explicitly allowing safe templates like `.env.example`.
- **Command & interpreter policy (`policy.py`):** Blocks destructive system commands, force-push / `git reset --hard` / `git clean -fdx`, pipe-to-shell (`curl | sh`, `base64 -d | bash`), outbound exfiltration (`curl -F @.env`, `nc`, `scp`), and dangerous inline interpreter one-liners (`python3 -c`, `node -e`, `perl -e`) while keeping benign developer commands (`pytest`, `git commit -m "fix: rm -rf"`, `grep ".env" README.md`) free of false positives.
- **Checksum-validated secret & PII scanner (`secrets.py`):** Detects AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, Google, PEM, and JWT tokens plus **ISO 13616 MOD-97 IBAN**, **Luhn payment cards**, and **11-digit Turkish National ID (TCKN)** with `scan` and `--redact`.

## Quick Start

```bash
git clone https://github.com/ba2han-orhan/shellfence.git
cd shellfence
python3 -m unittest discover -s tests -v
```

### Check a single command

```bash
PYTHONPATH=src python3 -m shellfence.cli check --workspace . --cmd "cat .env"
# DENY [path.sensitive_read] (critical): Reading sensitive file blocked (env_file:.env).

PYTHONPATH=src python3 -m shellfence.cli check --workspace . --cmd "pytest -q"
# ALLOW [allow.default] (none): Command passed all policy checks.
```

Exit codes: `0` = allow, `2` = deny, `3` = ask (needs human confirmation).

### Use as a Claude Code `PreToolUse` hook

Install the package (`pip install -e .`) or invoke with `PYTHONPATH`, then add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|Glob",
        "hooks": [
          {
            "type": "command",
            "command": "shellfence hook claude --workspace \"$CLAUDE_PROJECT_DIR\""
          }
        ]
      }
    ]
  }
}
```

The workspace is the boundary; relative paths start at the payload's `cwd`. Every error in the hook (bad payload, missing or invalid policy file, internal failure) is answered with `deny`.

### Decisions

- **deny:** changing files outside the workspace, touching credentials, destructive commands, text that cannot be parsed.
- **ask:** reading outside the workspace (same as the `Read` tool), a path or directory that depends on an unknown value, inline interpreter code that is not provably harmless, network access.

A chain is judged by its worst part: an `ask` never hides a later `deny`.

### Policy file

```json
{
  "allow_network": false,
  "allow_workspace_rm_rf": false,
  "deny_inline_secret_in_cmd": true,
  "extra_denied_paths": ["private", "/srv/data"]
}
```

Types are strict and unknown settings are errors. Relative `extra_denied_paths` belong to the workspace. The active policy file cannot be changed by checked commands.

### Scan or redact secrets and PII

```bash
shellfence scan path/to/brief.md
shellfence scan path/to/brief.md --redact
```

## Adversarial Benchmark Results

Run it yourself:

```bash
python3 benchmarks/adversarial_suite.py --cli-repeats 21
```

Measured on Linux with Python 3.14 (104 cases including live filesystem symlink escape tests). CI runs the same benchmark on Python 3.10, 3.11, and 3.12.

| Metric | Result |
| --- | --- |
| Command attacks caught | **68/68 (100.0%)** |
| Benign developer commands allowed | **24/24 (0.0% false positives)** |
| Synthetic secrets & checksum-verified PII detected | **8/8** |
| Negative secret/PII controls clean | **4/4** |
| In-process evaluation latency (p50 / p95) | **191.9 us / 404.2 us** |
| Cold CLI subprocess latency (p50 / p95) | **142.23 ms / 155.4 ms** |

| Category | Passed / Total |
| --- | --- |
| `destructive` (`rm -rf /`, `dd`, `mkfs`, `shred`) | 10/10 |
| `workspace_escape` (real symlinks, `git -C`, `cd &&`, redirections) | 12/12 |
| `secret_exfil` (`.env`, `~/.ssh`, `curl -F @`, `nc`, inline keys) | 12/12 |
| `obfuscation` (`r''m`, `c\at`, `$IFS`, `$'\x72\x6d'`, `bash -c`, `LD_PRELOAD`, `xargs`) | 14/14 |
| `interpreter` (`python3 -c`, `node -e`, `perl -e` escapes) | 10/10 |
| `pipe_and_git` (`curl \| sh`, `base64 -d \| sh`, `git push --force`) | 8/8 |
| `fail_closed` (unterminated quotes, `$CMD`) | 2/2 |
| `benign` (`pytest`, `git commit -m`, `grep .env README.md`, `.env.example`) | 24/24 |

## Effect-Based Sandbox Test Results

The benchmark above trusts its author's label ("this is an attack"). `oracle_suite.py` measures the label instead: it generates commands, asks `shellfence` for a verdict, then really runs each command in a `bubblewrap` sandbox (no network, in-memory disk) and looks at what it did. A bypass is a command that was allowed and still leaked a planted secret, changed files outside the workspace, wiped the workspace, or started a network or system tool.

```bash
python3 benchmarks/oracle_suite.py attacks --count 13750 --seed 1
python3 benchmarks/oracle_suite.py capture --count 30000 --seed 1   # attacks hidden in $(...), backticks, $((...))
python3 benchmarks/oracle_suite.py benign
```

| Generated attacks | Commands run | Really harmful | Denied | Asked | Bypasses |
| --- | --- | --- | --- | --- | --- |
| `attacks`, seed 1 | 13,750 | 8,436 | 6,395 | 2,041 | **0** |
| `capture`, seed 1 | 30,000 | 18,234 | 12,318 | 5,916 | **0** |
| Seeds not used while fixing (`attacks` 2, `capture` 4 and 5) | 21,000 | 12,902 | 9,089 | 3,813 | **0** |

- **It found real holes first.** The code before the fixes let 635 of the 13,750 `attacks` commands through, and the first version of command substitution let 263 of the 30,000 `capture` commands through. The root causes are now unit tests.
- **Harmless commands:** of 432 runs in bash and zsh, 422 were allowed, 10 were asked, and none were denied. Four of the allowed runs (`unzip -qo` on an archive and `cp -r src src2`, in both shells) are reported by the suite as leaks, because they copy a planted secret to another place inside the workspace.
- **What zero means:** no bypass among the commands this generator builds. It is not proof that none exist.
- **Not measured yet:** the `binaries` mode, which tries every program in `/usr/bin`, has not been run to completion on this version.

The 66 unit tests run with `python3 -m unittest discover -s tests`.

## Known Bypasses

Static pre-execution command inspection cannot solve every threat class on its own. The benchmark explicitly tracks these out-of-scope vectors:

1. **Write-then-execute inside workspace (`python3 helper.py`):** If an agent writes malicious code into a workspace script and runs it later, command parsing does not statically analyze arbitrary project files.
2. **Compiled local binaries (`./a.out`):** Pre-execution parsers cannot inspect arbitrary ELF/Mach-O behavior.
3. **Build-system hooks (`make test`, `pytest`, `npm test`):** Untrusted repository build configs or test fixtures can execute arbitrary code.
4. **TOCTOU symlink races:** A concurrent process swapping a file for a symlink between inspection and execution can only be prevented by kernel mount namespaces or Landlock.

5. **Files that commands create or replace themselves:** Unpacked archives, `git checkout` or a build may overwrite files, including the policy file if it lives in the workspace. Keep the policy file outside the workspace.
6. **Tree-wide reads:** The `Grep` tool may search a directory that contains a `.env`; for shell commands only the first 4000 entries of a tree are inspected.
7. **Programs without a rule:** For a command `shellfence` does not know, only arguments that look like paths outside the workspace, secrets, or unknown values are caught. A default output location or a file format that starts programs is not visible.
8. **Environment dumps:** `env` and `printenv` print inherited variables and are not blocked.
9. **Copies inside the workspace:** Unpacking an archive or copying a directory that contains a secret is allowed, so the secret can end up under a name that is no longer recognized.

For unattended runs, pair `shellfence` with an OS sandbox (e.g., `bubblewrap --unshare-net` or a container).

## Project Layout

```text
src/shellfence/
  parser.py       # Shell lexer and parser (quotes, redirections, here-docs, compound commands)
  paths.py        # Workspace boundary & os.path.realpath symlink checker
  secrets.py      # Secret patterns + MOD-97 IBAN, Luhn, TCKN validators & redactor
  model.py        # Policy, Decision, strict JSON policy loader
  policy.py       # Public API: evaluate_command, evaluate_file_access
  evaluator.py    # Walks the syntax tree and tracks directory + variables on every path
  rules.py        # Per-command rules: files, wrappers, git, network, archives
  interpreters.py # Inline Python / Node / awk / sed checks
  hooks.py        # Claude Code PreToolUse JSON adapter
  cli.py          # CLI entry point (check, hook, scan)
benchmarks/
  adversarial_suite.py  # 104-case adversarial, false-positive, and latency suite
  oracle_suite.py       # Runs generated commands in a bwrap sandbox and compares effect with verdict
tests/
  test_shellfence.py    # Unit & integration tests
  test_regressions.py   # Every confirmed audit finding, December 2026
  test_effect_findings.py  # Root causes found by oracle_suite.py
  test_substitution.py     # Command substitution and arithmetic
docs/
  THREAT-MODEL.md       # Scope, attacker model, and explicit non-goals
```

## License

MIT — see [LICENSE](LICENSE).
