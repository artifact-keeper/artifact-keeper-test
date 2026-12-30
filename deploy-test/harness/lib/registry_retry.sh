#!/usr/bin/env bash
# registry_retry.sh - retry a one-shot registry call (docker login, docker pull)
# through a transient ghcr.io failure.
#
# ghcr.io drops single requests in bursts (`Get "https://ghcr.io/v2/": EOF`,
# 503, a 401 from its token endpoint). One failed login or candidate pull used
# to fail the whole leg: ~25 gate legs went red that way in artifact-keeper
# run 46937192727.
#
#   registry_retry <label> <cmd> [args...]
#
# Runs <cmd> until it exits 0, at most one more time than there are delays.
# The command is re-run as given, so anything it reads on stdin (a
# --password-stdin secret) must be produced inside it, e.g. by a function that
# pipes the secret in. Never echoes the command line. Returns 1 after the last
# failed attempt and leaves the error annotation to the caller.
#
# Env:
#   REGISTRY_RETRY_DELAYS  seconds to wait before each retry, space separated
#                          (default "5 15": 3 attempts)

registry_retry() {
  local label="$1"; shift
  local delays="${REGISTRY_RETRY_DELAYS-5 15}"
  local attempts=1 attempt=1 d i wait
  for d in $delays; do
    case "$d" in
      ''|*[!0-9]*)
        echo "registry_retry: REGISTRY_RETRY_DELAYS must be whole seconds (got '${delays}')" >&2
        return 2 ;;
    esac
    attempts=$((attempts + 1))
  done
  while :; do
    if "$@"; then
      return 0
    fi
    if [ "$attempt" -ge "$attempts" ]; then
      echo "${label}: failed after ${attempts} attempt(s)" >&2
      return 1
    fi
    i=1
    wait=0
    for d in $delays; do
      if [ "$i" -eq "$attempt" ]; then wait="$d"; break; fi
      i=$((i + 1))
    done
    echo "${label}: attempt ${attempt}/${attempts} failed, retrying in ${wait}s" >&2
    [ "$wait" -eq 0 ] || sleep "$wait"
    attempt=$((attempt + 1))
  done
}
