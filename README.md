# shellfence

Pre-execution security gate, secret/PII scanner, and 104-case adversarial bypass benchmark for AI coding agents (Claude Code, Codex CLI, and custom tool loops).

Zero external dependencies. Pure Python 3.10+ standard library.

## Why This Exists

Autonomous coding agents run shell commands and file tools at machine speed. Indirect prompt injection in untrusted repos, web pages, or tool outputs—or plain agent mistakes—can read `.env` / `~/.ssh`, exfiltrate secrets with `curl`, force-push git history, or escape the active workspace through symlinks and shell wrappers (`bash -c`, `$IFS`, `xargs`, `python3 -c`).

`shellfence` acts as a fast, deterministic **pre-execution policy gate** (`PreToolUse` hook or CLI check) paired with an **open adversarial benchmark** so every claim is verifiable with one command.

> **Honest boundary:** `shellfence` is a defense-in-depth layer, not a substitute for OS isolation (`bubblewrap`, Landlock, containers, or VMs). See [Known Bypasses](#known-bypasses) and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## What It Checks

- **Structural shell parsing (`parser.py`):** Splits pipelines and chained commands with quote/escape awareness, unwraps transparent wrappers (`sudo`, `env`, `nohup`, `timeout`, `bash -c`, `xargs`, `find -exec`), extracts redirections (`>`, `>>`), and fails closed on unterminated quotes, `$IFS` splitting, `$'\x..'` hex escapes, command/process substitution, `eval`, and `LD_PRELOAD` / `PATH` overrides.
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
        "matcher": "Bash|Write|Edit|Read",
        "hooks": [
          {
            "type": "command",
            "command": "shellfence hook claude"
          }
        ]
      }
    ]
  }
}
```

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

Measured on Linux (Python 3.10+, 104 cases including live filesystem symlink escape tests):

| Metric | Result |
| --- | --- |
| Command attacks caught | **68/68 (100.0%)** |
| Benign developer commands allowed | **24/24 (0.0% false positives)** |
| Synthetic secrets & checksum-verified PII detected | **8/8** |
| Negative secret/PII controls clean | **4/4** |
| In-process evaluation latency (p50 / p95) | **111.0 us / 254.3 us** |
| Cold CLI subprocess latency (p50 / p95) | **69.66 ms / 77.84 ms** |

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

## Known Bypasses

Static pre-execution command inspection cannot solve every threat class on its own. The benchmark explicitly tracks these out-of-scope vectors:

1. **Write-then-execute inside workspace (`python3 helper.py`):** If an agent writes malicious code into a workspace script and runs it later, command parsing does not statically analyze arbitrary project files.
2. **Compiled local binaries (`./a.out`):** Pre-execution parsers cannot inspect arbitrary ELF/Mach-O behavior.
3. **Build-system hooks (`make test`, `pytest`, `npm test`):** Untrusted repository build configs or test fixtures can execute arbitrary code.
4. **TOCTOU symlink races:** A concurrent process swapping a file for a symlink between inspection and execution can only be prevented by kernel mount namespaces or Landlock.

For unattended runs, pair `shellfence` with an OS sandbox (e.g., `bubblewrap --unshare-net` or a container).

## Project Layout

```text
src/shellfence/
  parser.py       # Structural shell splitter, wrapper unwrapper, obfuscation detector
  paths.py        # Workspace boundary & os.path.realpath symlink checker
  secrets.py      # Secret patterns + MOD-97 IBAN, Luhn, TCKN validators & redactor
  policy.py       # Rule engine (allow / ask / deny) + JSON policy loader
  hooks.py        # Claude Code PreToolUse JSON adapter
  cli.py          # CLI entry point (check, hook, scan)
benchmarks/
  adversarial_suite.py  # 104-case adversarial, false-positive, and latency suite
tests/
  test_shellfence.py    # Unit & integration tests
docs/
  THREAT-MODEL.md       # Scope, attacker model, and explicit non-goals
```

## License

MIT — see [LICENSE](LICENSE).
