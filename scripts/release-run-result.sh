#!/usr/bin/env bash
# Wait until a GitHub Actions run has ended, and report how it ended.
#
# `gh run watch` fails when GitHub does not answer one request, while the run goes on.
# A good release then reads as a failed one. So this asks for the state of the run again
# and again, and only the end of the run gives a verdict.
#
# Usage: scripts/release-run-result.sh <run id>
# Exit 0: the run succeeded. Exit 1: it ended in another way, or gave no verdict in time.
set -euo pipefail

RUN_ID="${1:-}"
[ -n "$RUN_ID" ] || { echo "usage: $0 <run id>" >&2; exit 2; }
PAUSE="${RUN_RESULT_PAUSE_SECONDS:-15}"
LIMIT="${RUN_RESULT_LIMIT_SECONDS:-1600}"
ERRORS="$(mktemp)"; trap 'rm -f "$ERRORS"' EXIT

result=""
while :; do
  result="$(gh run view "$RUN_ID" --json status,conclusion \
    -q '.status + " " + (.conclusion // "")' 2>"$ERRORS" || true)"
  case "$result" in
    "completed success")
      echo "release workflow $RUN_ID succeeded"
      exit 0 ;;
    "completed ") ;; # The end can show a moment before the conclusion.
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
error="$(tail -1 "$ERRORS")"
echo "release workflow $RUN_ID gave no verdict in ${LIMIT}s (last answer: ${result:-none}${error:+, last error: $error}). Look at the run before you release again: it can still succeed."
exit 1
