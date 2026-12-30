#!/usr/bin/env bash
# =============================================================================
# tiers/composer-gateway-dist/oracle.sh  (artifact-keeper#6767)
#   A Composer Remote over an upstream that builds its archives on request and
#   keeps its metadata under its own metadata-url. See the manifest.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's control port), COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"; : "${TRIVY_PORT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "composer-gateway-dist-6767"
auth_admin
setup_workdir
W="$WORK_DIR"

SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_SUB="dtf-cgw-sub-${SUF}"    # upstream at /gateway, the issue's workaround
R_ROOT="dtf-cgw-root-${SUF}"  # upstream at the host root, needs metadata-url
R_MEM="dtf-cgw-mem-${SUF}"    # host root, the Virtual's only member
V="dtf-cgw-v-${SUF}"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.72"
PKG="dtf/gw"
REF="6767676767676767676767676767676767676767"
DIST="dist/${PKG}/1.0.0/${REF}.zip"
CLIENT="ak-dtf${DTF_SLOT}-client-composer"
INT="http://backend:8080/composer"

cleanup() {
  local k
  for k in "$V" "$R_MEM" "$R_ROOT" "$R_SUB"; do
    api_delete "/api/v1/repositories/${k}" >/dev/null 2>&1 || true
  done
  docker exec "$CLIENT" sh -c "rm -rf /tmp/cgw-${SUF}" >/dev/null 2>&1 || true
}
add_exit_handler "cleanup"

hget() { curl -s --max-time 60 -o "$2" -w '%{http_code}' -H "$(auth_header)" "${BASE_URL}$1" 2>/dev/null || echo 000; }
sha1() { sha1sum "$1" | cut -d' ' -f1; }
ttl() { # KEY SECONDS -> http code
  curl -s --max-time 30 -o /dev/null -w '%{http_code}' -X PUT -H "$(auth_header)" \
    -H 'Content-Type: application/json' -d "{\"cache_ttl_seconds\":$2}" \
    "${BASE_URL}/api/v1/repositories/$1/cache-ttl" 2>/dev/null || echo 000
}
docs() { curl -s --max-time 10 "${MOCK}/__stats" | jq -r '.documents // -1' 2>/dev/null || echo -1; }

# composer_run REPO DIR CMD -> exit code; output in $W/<DIR>.<CMD>.log. A fresh
# Composer cache per run, so every install downloads through the backend.
composer_run() {
  local repo="$1" dir="/tmp/cgw-${SUF}/$2" cmd="$3"
  cat > "$W/composer.json" <<JSON
{
  "name": "dtf/consumer",
  "require": { "${PKG}": "1.0.0" },
  "repositories": [ { "type": "composer", "url": "${INT}/${repo}" }, { "packagist.org": false } ],
  "config": { "secure-http": false }
}
JSON
  docker exec "$CLIENT" sh -c "mkdir -p ${dir} && rm -rf ${dir}/vendor ${dir}/cache" >/dev/null 2>&1
  docker cp "$W/composer.json" "${CLIENT}:${dir}/composer.json" >/dev/null 2>&1
  local rc=0
  docker exec -e COMPOSER_HOME="${dir}/home" -e COMPOSER_CACHE_DIR="${dir}/cache" -w "$dir" "$CLIENT" \
    composer "$cmd" --no-interaction --prefer-dist --no-progress > "$W/$2.$cmd.log" 2>&1 || rc=$?
  docker cp "${CLIENT}:${dir}/vendor/composer/installed.json" "$W/$2.$cmd.installed.json" >/dev/null 2>&1
  return "$rc"
}
installed_from() { jq -r --arg p "$PKG" '(.packages // .)[] | select(.name==$p) | .["installation-source"] // empty' "$1" 2>/dev/null; }

# update_then_install REPO DIR: `composer update` writes the lock and installs,
# the gateway publishes another document, then `composer install` from the
# lock into a fresh vendor/ with an empty cache. Prints "<update rc>
# <update source> <install rc> <install source>".
update_then_install() {
  local u=0 i=0
  composer_run "$1" "$2" update || u=$?
  sleep 2 # the 1 s metadata TTL lapses, so the next read is a new document
  hget "/composer/$1/p2/${PKG}.json" "$W/$2.rebuild.json" >/dev/null
  composer_run "$1" "$2" install || i=$?
  echo "$u $(installed_from "$W/$2.update.installed.json") $i $(installed_from "$W/$2.install.installed.json")"
}

# =============================================================================
begin_test "setup: Remotes at /gateway and at the host root, a Virtual over another root Remote"
err=""
create_repo "$R_SUB" composer remote "${UP}/gateway" || err+=" create-sub"
create_repo "$R_ROOT" composer remote "$UP" || err+=" create-root"
create_repo "$R_MEM" composer remote "$UP" || err+=" create-mem"
create_repo "$V" composer virtual || err+=" create-virtual"
api_post "/api/v1/repositories/${V}/members" "{\"member_key\":\"${R_MEM}\"}" >/dev/null 2>&1 || err+=" member"
for k in "$R_SUB" "$R_ROOT" "$R_MEM"; do
  [ "$(ttl "$k" 1)" = 200 ] || err+=" ttl-${k}"
done
[ "$(curl -s --max-time 10 "${MOCK}/__readyz")" = ok ] || err+=" mock"
if [ -n "$err" ]; then infra_fail "setup failed:${err}"; end_suite; fi
pass

# =============================================================================
begin_test "CONTROL: the gateway's archive matches its own shasum, and the next document publishes another"
d1=$(curl -s --max-time 10 "${MOCK}/gateway/p2/${PKG}.json" 2>/dev/null)
n1=$(docs)
d2=$(curl -s --max-time 10 "${MOCK}/gateway/p2/${PKG}.json" 2>/dev/null)
n2=$(docs)
s1=$(jq -r --arg p "$PKG" '.packages[$p][0].dist.shasum // empty' <<<"$d1" 2>/dev/null)
s2=$(jq -r --arg p "$PKG" '.packages[$p][0].dist.shasum // empty' <<<"$d2" 2>/dev/null)
curl -s --max-time 10 -o "$W/b1.zip" "${MOCK}/__build/${n1}"
if [ -n "$s1" ] && [ "$(sha1 "$W/b1.zip")" = "$s1" ] && [ -n "$s2" ] && [ "$s1" != "$s2" ]; then pass
else fail "doc1 shasum='${s1}' build sha1=$(sha1 "$W/b1.zip") doc2 shasum='${s2}' (documents ${n1}/${n2})"; fi

# =============================================================================
F="$W/sub_p2.json"; st=$(hget "/composer/${R_SUB}/p2/${PKG}.json" "$F")
shasum=$(jq -r --arg p "$PKG" '.packages[$p][0].dist.shasum // "<absent>"' "$F" 2>/dev/null)
begin_test "FIX #6767: the Remote's metadata carries no upstream shasum the archive it serves may not match"
if [ "$st" = 200 ] && { [ "$shasum" = "" ] || [ "$shasum" = "<absent>" ]; }; then pass
else fail "HTTP ${st} dist.shasum='${shasum}'" "$(head -c 300 "$F")"; fi

out=$(update_then_install "$R_SUB" sub)
begin_test "FIX #6767: composer update, then install from the lock after the gateway rebuilt the archive (Remote at /gateway)"
if [ "$out" = "0 dist 0 dist" ]; then pass
else fail "update rc/source, install rc/source: ${out}" "$(tail -6 "$W/sub.update.log"; tail -6 "$W/sub.install.log")"; fi

# A lock written before the fix holds the upstream shasum: `composer update
# --lock` rewrites it to the empty one the Remote now serves, after which an
# install from it works (the upgrade note of #6767).
D="/tmp/cgw-${SUF}/sub"
docker exec -w "$D" "$CLIENT" php -r '$f="composer.lock"; $l=json_decode(file_get_contents($f), true); foreach ($l["packages"] as &$p) { $p["dist"]["shasum"] = str_repeat("0", 40); } file_put_contents($f, json_encode($l, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));' >/dev/null 2>&1
rc=0
docker exec -e COMPOSER_HOME="${D}/home" -e COMPOSER_CACHE_DIR="${D}/cache2" -w "$D" "$CLIENT" \
  composer update --lock --no-interaction --no-progress > "$W/sub.relock.log" 2>&1 || rc=$?
docker cp "${CLIENT}:${D}/composer.lock" "$W/sub.relock.lock" >/dev/null 2>&1
relocked=$(jq -r --arg p "$PKG" '.packages[] | select(.name==$p) | .dist.shasum' "$W/sub.relock.lock" 2>/dev/null)
ri=0
docker exec "$CLIENT" sh -c "rm -rf ${D}/vendor ${D}/cache3" >/dev/null 2>&1
docker exec -e COMPOSER_HOME="${D}/home" -e COMPOSER_CACHE_DIR="${D}/cache3" -w "$D" "$CLIENT" \
  composer install --no-interaction --prefer-dist --no-progress > "$W/sub.reinstall.log" 2>&1 || ri=$?
begin_test "FIX #6767: composer update --lock rewrites an old lock's upstream shasum to the empty one, and install from it works"
if [ "$rc" = 0 ] && [ "$relocked" = "" ] && [ "$ri" = 0 ]; then pass
else fail "update --lock rc=${rc} shasum='${relocked}' install rc=${ri}" "$(tail -4 "$W/sub.relock.log"; tail -4 "$W/sub.reinstall.log")"; fi

sleep 2 # the 1 s metadata TTL lapses
a=$(hget "/composer/${R_SUB}/${DIST}" "$W/first.zip")
sleep 2 # the 1 s metadata TTL lapses
hget "/composer/${R_SUB}/p2/${PKG}.json" "$W/again.json" >/dev/null
b=$(hget "/composer/${R_SUB}/${DIST}" "$W/second.zip")
begin_test "FIX #6767: the locked archive is byte-identical after the gateway rebuilt it"
if [ "$a $b" = "200 200" ] && cmp -s "$W/first.zip" "$W/second.zip"; then pass
else fail "HTTP ${a}/${b} sha1 $(sha1 "$W/first.zip") vs $(sha1 "$W/second.zip")"; fi

# =============================================================================
F="$W/root_p2.json"; st=$(hget "/composer/${R_ROOT}/p2/${PKG}.json" "$F")
begin_test "FIX #6767: a Remote at the host root resolves p2 through the upstream's metadata-url"
url=$(jq -r --arg p "$PKG" '.packages[$p][0].dist.url // empty' "$F" 2>/dev/null)
if [ "$st" = 200 ] && [[ "$url" == *"/composer/${R_ROOT}/${DIST}" ]]; then pass
else fail "HTTP ${st} dist.url='${url}'" "$(head -c 300 "$F")"; fi

out=$(update_then_install "$R_ROOT" root)
begin_test "FIX #6767: composer update, then install from the lock (Remote at the host root)"
if [ "$out" = "0 dist 0 dist" ]; then pass
else fail "update rc/source, install rc/source: ${out}" "$(tail -6 "$W/root.update.log"; tail -6 "$W/root.install.log")"; fi

out=$(update_then_install "$V" virt)
begin_test "FIX #6767: composer update, then install from the lock through a Virtual"
if [ "$out" = "0 dist 0 dist" ]; then pass
else fail "update rc/source, install rc/source: ${out}" "$(tail -6 "$W/virt.update.log"; tail -6 "$W/virt.install.log")"; fi

end_suite
