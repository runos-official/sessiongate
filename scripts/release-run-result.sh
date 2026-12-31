#!/usr/bin/env bash
# Wait until a GitHub Actions run has ended, and report how it ended.
#
# `gh run watch` also fails when GitHub does not answer one request, while the run
# goes on. A good release then reads as a failed one. So the watch only waits, and
# the run itself gives the verdict, after it has ended.
#
# Usage: scripts/release-run-result.sh <run id>
# Exit 0: the run succeeded. Exit 1: it ended in another way, or gave no verdict in time.
set -euo pipefail

RUN_ID="${1:-}"
[ -n "$RUN_ID" ] || { echo "usage: $0 <run id>" >&2; exit 2; }
PAUSE="${RUN_RESULT_PAUSE_SECONDS:-15}"
LIMIT="${RUN_RESULT_LIMIT_SECONDS:-1600}"

result=""
while :; do
  gh run watch "$RUN_ID" --exit-status >/dev/null 2>&1 || true
  result="$(gh run view "$RUN_ID" --json status,conclusion \
    -q '.status + " " + (.conclusion // "")' 2>/dev/null || true)"
  case "$result" in
    "completed success")
      echo "release workflow $RUN_ID succeeded"
      exit 0 ;;
    completed*)
      echo "release workflow $RUN_ID ended with: ${result#completed }"
      gh run view "$RUN_ID" --json jobs -q '.jobs[] | select(.conclusion == "failure")
        | "failed job: " + .name + ", step: " + ([.steps[] | select(.conclusion == "failure") | .name] | join(", "))' \
        2>/dev/null || true
      echo "read its log with: gh run view $RUN_ID --log-failed"
      exit 1 ;;
  esac
  [ "$SECONDS" -lt "$LIMIT" ] || break
  sleep "$PAUSE"
done
echo "release workflow $RUN_ID gave no verdict in ${LIMIT}s (last answer: ${result:-none}). Look at the run before you release again: it can still succeed."
exit 1
