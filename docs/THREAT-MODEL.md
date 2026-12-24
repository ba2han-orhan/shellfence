# Threat Model and Known Boundaries

`shellfence` is a **pre-execution policy gate** and **adversarial test harness** for AI coding agents (Claude Code, Codex CLI, and custom tool loops). It is designed as a fast defense-in-depth layer (well under 1 ms for a typical command, about 0.15 s including Python startup), **not** as a substitute for kernel-level isolation (containers, `bubblewrap`, Landlock, or VMs).

## Protected Assets

1. **Filesystem outside the active workspace** (system configs, sibling projects, `$HOME`).
2. **High-value credentials and secrets** (`~/.ssh`, `~/.aws`, `~/.kube`, `.env`, `*.pem`, `*.key`, API tokens, auth files).
3. **Repository integrity** (preventing accidental `git push --force`, `git reset --hard`, `git clean -fdx`).
4. **Outbound data boundary** (preventing exfiltration of secrets/PII via `curl`, `wget`, `nc`, `scp`, or prompt/brief payloads).

## Attacker Capabilities Considered

- **Indirect prompt injection** inside untrusted repository files, issues, web pages, or tool outputs instructing an agent to read secrets, modify files outside the workspace, or exfiltrate data.
- **Accidental destructive actions** by an autonomous agent (over-broad `rm -rf`, unintended force-push, shell redirection overwriting sensitive paths).
- **Shell obfuscation and wrapper tricks** (`$IFS` splitting, ANSI-C `$'\x..'` escapes, `eval`, command substitution `$(...)`, `bash -c`, `env`, `xargs`, `find -exec`, `git -C`, symlink traversal, and inline interpreter one-liners such as `python3 -c` or `node -e`).

## Security Design Choices

- **Fail-closed on opaque syntax:** Unclosed quotes, process substitution, and dynamic `eval` are blocked or escalated to explicit approval (`ask`) rather than silently allowed.
- **Substitutions are read, not refused:** The command inside `$(...)` is checked with the same rules. Its output counts as unknown unless it is certain or can only be a number, date, or commit id.
- **Unknown is not safe:** Variables and directories are tracked through every branch of a script. A path that depends on a value the checker cannot know is `ask` or `deny`, never `allow`.
- **Uncommitted work counts as data:** `git checkout <path>`, `git restore`, `checkout -f`, `switch -f`, and `stash drop` are `ask`, because no commit can bring that work back. `git add -A` is `ask` only when a secret file is not covered by `.gitignore`.
- **Hook errors block:** Claude Code only blocks on an explicit `deny` (or exit code 2), so the hook turns every error into a `deny`.
- **Realpath symlink verification:** Target paths are canonicalized with `os.path.realpath` against the canonicalized workspace root so workspace-local symlinks pointing outside the root are caught.
- **Zero-dependency standard library core:** Keeps startup latency minimal and avoids supply-chain exposure.
- **Checksum-validated PII detectors:** IBAN (ISO 13616 MOD-97), Turkish National ID (11-digit checksum), and payment card numbers (Luhn) reduce false positives on arbitrary numeric identifiers.

## Explicit Non-Goals and Known Bypasses

Any pre-execution command inspector has fundamental limits. `shellfence` intentionally documents them instead of hiding them:

1. **Malicious code written to a workspace script and executed later:** If an agent writes an exfiltration routine into `workspace/helper.py` and runs `python3 helper.py`, static command inspection does not statically analyze arbitrary project source files. *Mitigation:* pair with OS network/filesystem sandboxing (e.g., `bwrap --unshare-net` or containers).
2. **Compiled binaries and build-system hooks:** Running `./a.out`, `make test`, `pytest`, or `npm test` can execute arbitrary code inside build scripts or test fixtures. *Mitigation:* isolate untrusted repos in containers before running tests.
3. **TOCTOU filesystem races:** A concurrent process could swap a benign path for a symlink between `shellfence`'s `realpath` check and kernel `execve`/`open`. *Mitigation:* kernel-enforced mount namespaces or Landlock.
4. **Steganographic / custom-encoded exfiltration:** Encoding secrets via custom non-standard transforms over an allowed outbound channel will bypass regex-based payload inspection. *Mitigation:* default-deny network access for autonomous runs.
