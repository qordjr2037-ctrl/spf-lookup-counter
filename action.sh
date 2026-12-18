#!/usr/bin/env bash
set -uo pipefail
here="${GITHUB_ACTION_PATH:-$(cd "$(dirname "$0")" && pwd)}"
tmp="${RUNNER_TEMP:-/tmp}"
bin="$tmp/spf-lookup-counter"
[ "${RUNNER_OS:-}" = "Windows" ] && bin="$bin.exe"
(cd "$here" && go build -o "$bin" .) || { echo "::error::build failed"; exit 1; }
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
out="${GITHUB_OUTPUT:-/dev/null}"
limit="${INPUT_LIMIT:-10}"
failon="${INPUT_FAIL_ON:-permerror}"
args=(-limit "$limit")
[ -n "${INPUT_RESOLVER:-}" ] && args+=(-resolver "$INPUT_RESOLVER")
domains=$(printf '%s' "${INPUT_DOMAINS:-}" | tr ',\r\n' '   ')
[ -z "${domains// /}" ] && { echo "::error::no domains given"; exit 1; }
rank() { case "$1" in ok) echo 0;; none) echo 1;; error) echo 2;; *) echo 3;; esac; }
max=0; worst=ok
{ echo "### SPF lookup budget (limit $limit)"; echo; echo "| domain | DNS lookups | void lookups | status |"; echo "|---|---|---|---|"; } >> "$summary"
for d in $domains; do
  "$bin" "${args[@]}" "$d"
  j=$("$bin" -json "${args[@]}" "$d")
  n=$(printf '%s\n' "$j" | grep -m1 '"lookups"' | tr -dc '0-9')
  v=$(printf '%s\n' "$j" | grep -m1 '"void_lookups"' | tr -dc '0-9')
  s=$(printf '%s\n' "$j" | grep -m1 '"status"' | sed 's/.*: *"\([a-z]*\)".*/\1/')
  n=${n:-0}; v=${v:-0}; s=${s:-error}
  echo "| $d | $n / $limit | $v / 2 | $s |" >> "$summary"
  [ "$n" -gt "$max" ] && max=$n
  [ "$(rank "$s")" -gt "$(rank "$worst")" ] && worst=$s
  case "$s" in
    permerror) echo "::error title=SPF permerror::$d uses $n DNS lookups (limit $limit), $v void lookups";;
    ok) ;;
    *) echo "::warning title=SPF $s::$d SPF status $s";;
  esac
done
{ echo; echo "Browser version and provider include costs: https://qordjr2037-ctrl.github.io/b2b-free-tools/spf-dkim-dmarc-checker/"; } >> "$summary"
echo "max-lookups=$max" >> "$out"
echo "status=$worst" >> "$out"
case "$failon" in
  never) exit 0;;
  error) [ "$worst" = ok ] && exit 0 || exit 1;;
  *) [ "$worst" = permerror ] && exit 1 || exit 0;;
esac
