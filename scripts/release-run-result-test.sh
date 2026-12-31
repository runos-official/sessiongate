#!/usr/bin/env bash
# Tests release-run-result.sh with a stand-in for gh. No network.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# Each `view` of the status takes the next line of the file answers, and the last
# line stays. `watch` is not used: it fails when the connection drops, and it can hang.
cat > "$TMP/gh" <<'GH'
#!/usr/bin/env bash
case "$*" in
  *"--json jobs"*) echo "failed job: image, step: Push" ;;
  *"--json status,conclusion"*)
    answer="$(head -1 "$GH_ANSWERS")"
    if [ "$(wc -l < "$GH_ANSWERS")" -gt 1 ]; then
      tail -n +2 "$GH_ANSWERS" > "$GH_ANSWERS.next"; mv "$GH_ANSWERS.next" "$GH_ANSWERS"
    fi
    [ "$answer" != "no answer" ] || { echo "gh: no connection" >&2; exit 1; }
    echo "$answer" ;;
esac
GH
chmod +x "$TMP/gh"

failed=0
# expect <name> <exit code> <text in the output> <limit in seconds> <answer>...
expect() {
  local name="$1" want="$2" text="$3" limit="$4" out rc=0
  shift 4
  printf '%s\n' "$@" > "$TMP/answers"
  out="$(PATH="$TMP:$PATH" GH_ANSWERS="$TMP/answers" RUN_RESULT_PAUSE_SECONDS=0 \
    RUN_RESULT_LIMIT_SECONDS="$limit" bash "$HERE/release-run-result.sh" 4711 2>&1)" || rc=$?
  if [ "$rc" = "$want" ] && [[ "$out" == *"$text"* ]]; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit $rc, want $want; output: $out"; failed=1
  fi
}

expect "a run that goes on after a request without an answer, and succeeds" 0 "4711 succeeded" 60 \
  "in_progress " "no answer" "queued " "completed success"
expect "an end without a conclusion is no verdict yet" 0 "4711 succeeded" 60 "completed " "completed success"
expect "a run that fails names the job and the step" 1 "failed job: image, step: Push" 60 \
  "in_progress " "completed failure"
expect "a cancelled run is no success" 1 "ended with: cancelled" 60 "completed cancelled"
expect "a run without an end gives no verdict" 1 "gave no verdict in 0s (last answer: in_progress" 0 "in_progress "
expect "GitHub never answers" 1 "last answer: none, last error: gh: no connection" 0 "no answer"

exit "$failed"
