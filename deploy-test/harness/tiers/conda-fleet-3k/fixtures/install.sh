#!/bin/sh
# =============================================================================
# conda-fleet-3k/fixtures/install.sh: one fleet installer (runs inside the
# client container)
# =============================================================================
# env: CLIENT   pixi | conda | micromamba
#      ID       installer number (the result file name)
#      LOCKS    directory holding pixi.toml, pixi.lock and explicit.txt
#      OUT      directory the result JSON and log are written to
#      EXPECT   packages the lock pins (markers that must be linked)
#
# Installs the locked environment from a cold client cache (the cache lives in
# this container's /tmp) and writes $OUT/$ID.json:
#   {"id","client","rc","wall","linked","active_opens","emfile","retries","tail"}
# active_opens is the TCP ActiveOpens delta of this container's network
# namespace over the install: the connections this installer opened.
# =============================================================================
set -u
CLIENT="${CLIENT:?}"; ID="${ID:?}"; LOCKS="${LOCKS:-/locks}"; OUT="${OUT:-/results}"
EXPECT="${EXPECT:-0}"
LOG="${OUT}/${ID}.log"

tcp_active_opens() { awk '/^Tcp:/ { n++; if (n == 2) print $6 }' /proc/net/snmp; }
now() { date +%s.%N; }

a0="$(tcp_active_opens)"
t0="$(now)"
case "$CLIENT" in
  pixi)
    mkdir -p /tmp/ws && cp "$LOCKS/pixi.toml" "$LOCKS/pixi.lock" /tmp/ws/
    cd /tmp/ws || exit 99
    PIXI_CACHE_DIR=/tmp/cache RATTLER_CACHE_DIR=/tmp/cache \
      pixi install --frozen --concurrent-downloads "${FLEET_CONCURRENCY:-50}" > "$LOG" 2>&1
    rc=$?
    prefix=/tmp/ws/.pixi/envs/default
    ;;
  conda)
    CONDA_PKGS_DIRS=/tmp/pkgs CONDA_FETCH_THREADS="${FLEET_CONCURRENCY:-50}" \
      conda create -y -q -p /tmp/env --file "$LOCKS/explicit.txt" > "$LOG" 2>&1
    rc=$?
    prefix=/tmp/env
    ;;
  micromamba)
    MAMBA_ROOT_PREFIX=/tmp/mamba MAMBA_DOWNLOAD_THREADS="${FLEET_CONCURRENCY:-50}" \
      micromamba create -y -p /tmp/env --no-rc -f "$LOCKS/explicit.txt" > "$LOG" 2>&1
    rc=$?
    prefix=/tmp/env
    ;;
  *) echo "unknown CLIENT $CLIENT" > "$LOG"; rc=98; prefix=/nonexistent ;;
esac
t1="$(now)"
a1="$(tcp_active_opens)"

linked=$(ls "$prefix"/share/*/marker.txt 2>/dev/null | wc -l | tr -d ' ')
emfile=$(grep -ci 'too many open files' "$LOG" 2>/dev/null || true)
retries=$(grep -ciE 'retry|retrying|503' "$LOG" 2>/dev/null || true)
# The last lines of the log as printable ASCII, JSON-escaped (no jq in the
# client images; a byte cut can split a multi-byte character).
tail_txt=$(tail -c 600 "$LOG" 2>/dev/null | tr '\n' ' ' | LC_ALL=C tr -cd '\040-\176' \
  | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }')

printf '{"id":"%s","client":"%s","rc":%d,"wall":%s,"linked":%d,"expect":%d,"active_opens":%d,"emfile":%d,"retries":%d,"tail":"%s"}\n' \
  "$ID" "$CLIENT" "$rc" "$wall" "${linked:-0}" "$EXPECT" "$(( a1 - a0 ))" "${emfile:-0}" "${retries:-0}" "$tail_txt" \
  > "${OUT}/${ID}.json.tmp" && mv "${OUT}/${ID}.json.tmp" "${OUT}/${ID}.json"
exit 0
