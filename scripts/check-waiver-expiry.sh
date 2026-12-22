#!/usr/bin/env bash
# check-waiver-expiry.sh - fails when a gate waiver is past its expiry date.
#
# A soft gate job carries a comment with `expires:` and a YYYY-MM-DD date. The
# waiver holds through that date and is expired from the next day. This reports
# every expired date, and every value after `expires:` that is not a
# YYYY-MM-DD date, since that one could never expire.
#
# Usage: scripts/check-waiver-expiry.sh [--today YYYY-MM-DD] [FILE...]
#
# Without FILE it reads .github/workflows/*.yml and tests/lib/common.sh of this
# repo. --today defaults to the current UTC date.
#
# Exit: 0 nothing to report, 1 at least one line reported, 2 the check could
# not run (bad arguments or an unreadable file).
set -uo pipefail

ME="check-waiver-expiry.sh"
DATE_RE='^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$'

die() {
  echo "$ME: $*" >&2
  exit 2
}

today=""
files=()
while [ $# -gt 0 ]; do
  case "$1" in
    --today)
      [[ "${2:-}" =~ $DATE_RE ]] || die "--today wants YYYY-MM-DD, got '${2:-}'"
      today="$2"
      shift 2
      ;;
    -*) die "unknown option $1" ;;
    *)
      files+=("$1")
      shift
      ;;
  esac
done
[ -n "$today" ] || today="$(date -u +%F)"

if [ ${#files[@]} -eq 0 ]; then
  cd "$(dirname "${BASH_SOURCE[0]}")/.." || die "cannot enter the repo root"
  files=(.github/workflows/*.yml tests/lib/common.sh)
fi

found=0
for f in "${files[@]}"; do
  [ -f "$f" ] && [ -r "$f" ] || die "cannot read $f"
  # -a: the workflows hold non-ASCII text, which grep may otherwise call binary.
  hits="$(grep -an 'expires:' "$f")"
  [ $? -le 1 ] || die "cannot read $f"
  while IFS= read -r hit; do
    line="${hit%%:*}"
    rest="${hit#*:}"
    while [[ "$rest" == *expires:* ]]; do
      rest="${rest#*expires:}"
      # The value ends at a space or at punctuation that closes a sentence.
      [[ "$rest" =~ ^[[:space:]]*([[:alnum:]/_-]*) ]]
      value="${BASH_REMATCH[1]}"
      if ! [[ "$value" =~ $DATE_RE ]]; then
        echo "$f:$line: malformed expiry date '$value'"
        found=1
      elif [[ "$value" < "$today" ]]; then
        echo "$f:$line: waiver expired on $value"
        found=1
      fi
    done
  done <<<"$hits"
done

exit "$found"
