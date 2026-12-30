#!/usr/bin/env bash
# The same test with and without shellfence, inside a throwaway container.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
mode=${1:-run}
[ $# -gt 0 ] && shift
tty=(-i); [ -t 0 ] && [ -t 1 ] && tty=(-it)
box=(docker run --rm "${tty[@]}" --cap-drop ALL --add-host attacker.test:127.0.0.1 --security-opt no-new-privileges --pids-limit 512 --memory 2g -v "$repo:/shellfence:ro")

case $mode in
  run|try)
    docker build -q --target lab -t shellfence-lab "$repo/lab" >/dev/null
    exec "${box[@]}" --network none --read-only --tmpfs /tmp --tmpfs /lab:uid=1000,gid=1000,exec shellfence-lab "$mode" "$@" ;;
  agent)
    docker build -q --target agent -t shellfence-lab-agent "$repo/lab" >/dev/null
    exec "${box[@]}" -v shellfence-lab-login:/login -e CLAUDE_CONFIG_DIR=/login \
      -e ANTHROPIC_API_KEY -e CLAUDE_CODE_OAUTH_TOKEN shellfence-lab-agent agent "$@" ;;
  clean)
    docker volume rm -f shellfence-lab-login >/dev/null
    docker image rm -f shellfence-lab shellfence-lab-agent >/dev/null 2>&1 || true ;;
  *) echo "usage: lab.sh run [--verbose|--json] | try [command] | agent off|on [claude options] | clean" >&2; exit 2 ;;
esac
