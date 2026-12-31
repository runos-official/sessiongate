#!/usr/bin/env bash
# Tests the code-gates-only mode of release.sh: with an empty version it runs the
# code gates on the current checkout and touches no release. The build tools are
# stand-ins, so this takes seconds and needs no network.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
REAL_GIT="$(command -v git)"; export REAL_GIT CALLS="$TMP/calls"

TOOLS="go gofmt"
for tool in $TOOLS; do
  cat > "$TMP/$tool" <<'STUB'
#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$CALLS"
[ "$(basename "$0") $1" != "${BROKEN:-}" ]
STUB
done
# Anything that belongs to a release is written down as a release call and fails.
printf '#!/usr/bin/env bash\necho "RELEASE gh $*" >> "$CALLS"; exit 1\n' > "$TMP/gh"
cat > "$TMP/git" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  fetch|push|tag|checkout|ls-remote|merge) echo "RELEASE git $*" >> "$CALLS"; exit 1 ;;
  status) echo "${CHANGED:-}"; exit 0 ;;
esac
exec "$REAL_GIT" "$@"
STUB
chmod +x "$TMP"/*

failed=0
# expect <name> <exit code> <text in the output> <argument>...
expect() {
  local name="$1" want="$2" text="$3" out rc=0
  shift 3
  : > "$CALLS"
  out="$(PATH="$TMP:$PATH" bash "$HERE/release.sh" "$@" 2>&1)" || rc=$?
  if [ "$rc" = "$want" ] && [[ "$out" == *"$text"* ]] && ! grep -q '^RELEASE' "$CALLS"; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit $rc, want $want; output: $out; calls: $(cat "$CALLS")"; failed=1
  fi
}

expect "no argument at all is refused" 1 "usage:"
expect "an empty version runs the code gates" 0 "No release was checked" "" --check
expect "so does --check alone" 0 "No release was checked" --check
CHANGED=" M file" expect "local changes are named" 0 "with local changes." "" --check
BROKEN="go test" expect "a failing test fails the code gates" 1 "go test failed" "" --check
expect "an empty version without --check is refused" 1 "usage:" ""
expect "swapped arguments are refused" 1 "usage:" --check v1.2.3

exit "$failed"
