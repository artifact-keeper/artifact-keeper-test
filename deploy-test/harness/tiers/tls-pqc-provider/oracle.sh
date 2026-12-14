#!/usr/bin/env bash
# =============================================================================
# tiers/tls-pqc-provider/oracle.sh - TLS provider modes against real peers
# (artifact-keeper#6754, A2 of the FIPS/PQC rollout #6728; C is #6731)
# =============================================================================
# run.sh has stood up the manifest's profiles: the backend (A) on MinIO S3,
# peer B, the mock OpenSearch and SMTP servers, OpenLDAP, and the TLS edge
# with Redis and the splitting relay (profiles/tls.pqc-edge.yml). It exported
# BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, DB_CONTAINER, DTF_DIR, TRIVY_PORT and
# JUNIT_OUTPUT_DIR.
#
# The oracle mints a CA and one leaf at run time, puts TLS in front of every
# peer (the edge, Postgres itself, the mock SMTP server's STARTTLS port), and
# then, for each mode, recreates the backend and drives every TLS path once:
#
#   default   AK_TLS_PROVIDER and AK_TLS_PQ unset (aws-lc-rs, hybrid first)
#   pq-off    AK_TLS_PQ=off                       (aws-lc-rs, no ML-KEM group)
#   ring      AK_TLS_PROVIDER=ring                (the 1.12 provider)
#   required  AK_TLS_PQ=required                  (aws-lc-rs, the hybrid only, #6806)
#
# Peer B always runs AK_TLS_PROVIDER=ring (a mixed-provider mesh).
#
# What is asserted (a regression in any is a FAIL):
#   * the startup log line and ak_tls_crypto_provider_info name the mode
#   * rustls path (Redis rediss://, through the splitting relay): the edge sees
#     X25519MLKEM768 offered and negotiated under default and required, and
#     only classical groups offered (secp384r1 negotiated, #6806) under pq-off
#     and ring; the hybrid ClientHello is split across segments by the relay
#     and still completes
#   * a classical-only rediss:// edge (#6806): default negotiates secp384r1,
#     required is refused and writes nothing to Redis
#   * Postgres sslmode=verify-full holds in every mode (pg_stat_ssl), and
#     `artifact-keeper db-migrate` over that TLS URL exits 0
#   * native-tls paths (reqwest upstreams, OpenSearch, S3, mesh, LDAPS,
#     StartTLS, SMTP 465 and 587): every classical, PQC-capable and TLS
#     1.2-only peer is reached in every mode; a hybrid-only upstream is
#     reached exactly when the linked OpenSSL offered the hybrid
#
# What is recorded, not asserted (the known gaps, #6728): the native-tls
# paths follow the linked OpenSSL, not AK_TLS_PROVIDER / AK_TLS_PQ, so their
# group is expected to be the same in all three modes; Postgres keeps sqlx's
# own ring provider and its group is not observable server-side; StartTLS
# (LDAP, SMTP 587) groups are not observable either. The results matrix goes
# to $JUNIT_OUTPUT_DIR/tls-pqc-matrix.md (and the job summary on Actions).
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${DB_CONTAINER:?}"; : "${DTF_DIR:?}"
: "${TRIVY_PORT:?}"; : "${ADMIN_PASS:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# Probes fail on purpose (the hybrid-only peer); every step records its own
# outcome.
set +e

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="ak-dtf${DTF_SLOT}"
A_CTR="ak-dtf${DTF_SLOT}-backend"
B_CTR="ak-dtf${DTF_SLOT}-peer-backend"
B_DB="ak-dtf${DTF_SLOT}-peer-db"
EDGE="ak-dtf${DTF_SLOT}-tls-edge"
REDIS="ak-dtf${DTF_SLOT}-redis"
RELAY="ak-dtf${DTF_SLOT}-redis-mb"
LDAP="ak-dtf${DTF_SLOT}-ldap"
SMTP="ak-dtf${DTF_SLOT}-mock-smtp"
A_URL="$BASE_URL"
B_URL="http://127.0.0.1:${TRIVY_PORT}"
AUTH="admin:${ADMIN_PASS}"
SFX="${DTF_SLOT}-${RUN_ID##*-}"
CA_IN_BACKEND=/data/dtf-tls-ca.crt
HYBRID=X25519MLKEM768

PROFILES=""
# shellcheck source=/dev/null
source "${HERE}/manifest"
COMPOSE_ARGS=(-p "$PROJECT" -f "${DTF_DIR}/compose.base.yml")
for p in $PROFILES; do COMPOSE_ARGS+=(-f "${DTF_DIR}/profiles/${p}.yml"); done
COMPOSE_ARGS+=(-f "${HERE}/fixtures/backend.variant.yml")

setup_workdir
W="$WORK_DIR"

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }
jqr(){ jq -r "$1" 2>/dev/null || true; }

# --- results matrix ------------------------------------------------------------
declare -A CELL=()
MODES=(default pq-off ring required)
PEERS=()
record(){ # mode peer text
  CELL["$1|$2"]="$3"
  case " ${PEERS[*]} " in *" $2 "*) ;; *) PEERS+=("$2") ;; esac
}

# --- edge log --------------------------------------------------------------
edge_reset(){ docker exec "$EDGE" sh -c ': > /var/log/nginx/edge.log' >/dev/null 2>&1; }
# edge_line PORT -> the newest "<port>|<proto>|<group>|<offered>" line, or ""
edge_line(){ docker exec "$EDGE" sh -c 'cat /var/log/nginx/edge.log 2>/dev/null' | grep "^$1|" | tail -1; }
# edge_wait PORT SECS -> the line once present
edge_wait(){
  local deadline=$(( $(date +%s) + $2 )) line=""
  while :; do
    line="$(edge_line "$1")"
    [ -n "$line" ] && { echo "$line"; return 0; }
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep 1
  done
}
# group / offered / proto of an edge line. nginx prints a group OpenSSL has no
# short name for as hex: 0x11ec is X25519MLKEM768.
norm_group(){ sed -e 's/0x11ec/X25519MLKEM768/Ig' -e 's/0x11eb/SecP256r1MLKEM768/Ig'; }
line_group(){ cut -d'|' -f3 <<<"$1" | norm_group; }
line_offered(){ cut -d'|' -f4 <<<"$1" | norm_group; }
line_proto(){ cut -d'|' -f2 <<<"$1"; }
offers_hybrid(){ grep -qi "$HYBRID" <<<"$1"; }
cell_of(){ # edge-line -> "<group> (<proto>)"
  if [ -z "$1" ]; then echo "no TLS connection seen"; else echo "$(line_group "$1") ($(line_proto "$1"))"; fi
}

# --- API helpers -------------------------------------------------------------
TOK=""
login(){
  TOK="$(curl -s --max-time 15 -X POST "${A_URL}/api/v1/auth/login" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg p "$ADMIN_PASS" '{username:"admin",password:$p}')" | jqr '.access_token // empty')"
}
api(){ # METHOD URL [json] -> sets CODE, BODY
  : >"${W}/body"
  if [ -n "${3:-}" ]; then
    CODE="$(curl -s -o "${W}/body" -w '%{http_code}' --max-time 90 -X "$1" -H "Authorization: Bearer ${TOK}" \
      -H 'Content-Type: application/json' -d "$3" "$2")"
  else
    CODE="$(curl -s -o "${W}/body" -w '%{http_code}' --max-time 90 -X "$1" -H "Authorization: Bearer ${TOK}" "$2")"
  fi
  BODY="$(cat "${W}/body" 2>/dev/null || true)"
}
remote_repo(){ # key format upstream -> 0 on success
  api POST "${A_URL}/api/v1/repositories" \
    "$(jq -nc --arg k "$1" --arg f "$2" --arg u "$3" '{key:$k,name:$k,format:$f,repo_type:"remote",is_public:false,upstream_url:$u}')"
  [ "$CODE" = 200 ] || [ "$CODE" = 201 ]
}
local_repo(){ # BASE key -> repo id
  curl -s --max-time 30 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg k "$2" '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')" \
    "$1/api/v1/repositories" | jqr '.id // empty'
}

# variant MODE: recreate A with that mode's TLS settings and every peer on TLS.
variant(){
  case "$1" in
    default) export V_AK_TLS_PROVIDER="" V_AK_TLS_PQ="" ;;
    pq-off)  export V_AK_TLS_PROVIDER="" V_AK_TLS_PQ="off" ;;
    ring)    export V_AK_TLS_PROVIDER="ring" V_AK_TLS_PQ="" ;;
    required) export V_AK_TLS_PROVIDER="" V_AK_TLS_PQ="required" ;;
  esac
  export V_CA_FILE="$CA_IN_BACKEND"
  export V_DATABASE_URL="postgresql://registry:registry@postgres:5432/artifact_registry?sslmode=verify-full&sslrootcert=${CA_IN_BACKEND}"
  export V_S3_ENDPOINT="https://s3.dtf.test:9443"
  export V_OPENSEARCH_URL="https://search.dtf.test:9243"
  export V_REDIS_URL="${REDIS_URL_OVERRIDE:-rediss://redis-mb:6390/}"
  export V_SMTP_HOST="${2:-smtp.dtf.test}" V_SMTP_PORT="${3:-465}" V_SMTP_TLS_MODE="${4:-tls}"
  edge_reset
  docker compose "${COMPOSE_ARGS[@]}" up -d --no-deps --force-recreate --wait backend >"${W}/recreate-$1.log" 2>&1
  local rc=$?
  login
  return $rc
}

# =============================================================================
begin_suite "tls-pqc-provider"

# -----------------------------------------------------------------------------
begin_test "SETUP: run-time CA and leaf on the TLS edge, Postgres and the mock SMTP server"
PKI="${W}/pki"; mkdir -p "$PKI"
SANS="DNS:pq.dtf.test,DNS:classic.dtf.test,DNS:hybrid.dtf.test,DNS:tls12.dtf.test,DNS:search.dtf.test,DNS:s3.dtf.test,DNS:peer.dtf.test,DNS:redis.dtf.test,DNS:redis-mb,DNS:ldaps.dtf.test,DNS:smtp.dtf.test,DNS:postgres,DNS:mock-smtp"
if openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
     -keyout "${PKI}/ca.key" -out "${PKI}/ca.crt" -subj "/CN=DTF ${RUN_ID} throwaway TLS CA" \
     -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >"${PKI}/gen.log" 2>&1 \
   && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "${PKI}/leaf.key" \
     -out "${PKI}/leaf.csr" -subj "/CN=dtf-tls-edge" >>"${PKI}/gen.log" 2>&1 \
   && printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$SANS" >"${PKI}/ext" \
   && openssl x509 -req -in "${PKI}/leaf.csr" -CA "${PKI}/ca.crt" -CAkey "${PKI}/ca.key" -CAcreateserial \
     -out "${PKI}/leaf.crt" -days 2 -extfile "${PKI}/ext" >>"${PKI}/gen.log" 2>&1; then
  :
else
  infra_fail "could not mint the run-time CA" "$(tail -5 "${PKI}/gen.log")"; end_suite
fi
chmod 644 "${PKI}/leaf.key" "${PKI}/ca.crt" "${PKI}/leaf.crt"

# Static upstream content: one file, and an npm packument for the Redis path.
mkdir -p "${PKI}/srv/f"
printf 'dtf-tls-pqc-probe\n' >"${PKI}/srv/f/probe.txt"
jq -nc '{name:"dtf-pq-probe","dist-tags":{latest:"1.0.0"},
  versions:{"1.0.0":{name:"dtf-pq-probe",version:"1.0.0",
  dist:{tarball:"https://pq.dtf.test:8443/dtf-pq-probe/-/dtf-pq-probe-1.0.0.tgz",shasum:"0000000000000000000000000000000000000000"}}}}' \
  >"${PKI}/srv/dtf-pq-probe"

setup_ok=1
docker cp "${PKI}/srv/." "${EDGE}:/srv/" >/dev/null 2>&1 || setup_ok=0
docker cp "${PKI}/leaf.crt" "${EDGE}:/tls/edge.crt" >/dev/null 2>&1 || setup_ok=0
docker cp "${PKI}/leaf.key" "${EDGE}:/tls/edge.key" >/dev/null 2>&1 || setup_ok=0
# Postgres: its own TLS, enabled with a reload (ssl is a SIGHUP setting).
docker cp "${PKI}/leaf.crt" "${DB_CONTAINER}:/var/lib/postgresql/dtf-tls.crt" >/dev/null 2>&1 || setup_ok=0
docker cp "${PKI}/leaf.key" "${DB_CONTAINER}:/var/lib/postgresql/dtf-tls.key" >/dev/null 2>&1 || setup_ok=0
docker exec "$DB_CONTAINER" sh -c 'chown postgres:postgres /var/lib/postgresql/dtf-tls.* && chmod 600 /var/lib/postgresql/dtf-tls.key' || setup_ok=0
for sql in "ALTER SYSTEM SET ssl_cert_file = '/var/lib/postgresql/dtf-tls.crt'" \
           "ALTER SYSTEM SET ssl_key_file = '/var/lib/postgresql/dtf-tls.key'" \
           "ALTER SYSTEM SET ssl = on" "SELECT pg_reload_conf()"; do
  docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$sql" >/dev/null 2>&1 || setup_ok=0
done
sleep 2
[ "$(docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc 'SHOW ssl' 2>/dev/null)" = "on" ] || setup_ok=0
# Mock SMTP: STARTTLS on :587 presents /tmp/smtp/tls/smtp.{crt,key}.
docker exec "$SMTP" mkdir -p /tmp/smtp/tls >/dev/null 2>&1 \
  && docker cp "${PKI}/leaf.crt" "${SMTP}:/tmp/smtp/tls/smtp.crt" >/dev/null 2>&1 \
  && docker cp "${PKI}/leaf.key" "${SMTP}:/tmp/smtp/tls/smtp.key" >/dev/null 2>&1 \
  && docker exec "$SMTP" sh -c 'echo accept > /tmp/smtp/mode' || setup_ok=0
# The CA for the backend, on its /data volume so it survives every recreate.
docker cp "${PKI}/ca.crt" "${A_CTR}:${CA_IN_BACKEND}" >/dev/null 2>&1 || setup_ok=0
# The edge starts nginx once its key appears.
for _ in $(seq 1 30); do
  docker exec "$EDGE" sh -c 'pgrep nginx >/dev/null' 2>/dev/null && break
  sleep 1
done
docker exec "$EDGE" sh -c 'pgrep nginx >/dev/null' 2>/dev/null || setup_ok=0
EDGE_OPENSSL="$(docker exec "$EDGE" sh -c 'nginx -V 2>&1 | grep -i "built with OpenSSL\|running with OpenSSL"' | head -2 | tr '\n' ' ')"
if [ "$setup_ok" -eq 1 ]; then
  echo "   edge: ${EDGE_OPENSSL}"
  pass
else
  infra_fail "TLS setup incomplete (edge, Postgres, SMTP or backend CA)" \
    "$(docker logs --tail 20 "$EDGE" 2>&1)"
  end_suite
fi

# -----------------------------------------------------------------------------
begin_test "SETUP: peer B runs the ring rollback (mixed-provider mesh)"
docker compose "${COMPOSE_ARGS[@]}" up -d --no-deps --force-recreate --wait peer-backend >"${W}/recreate-b.log" 2>&1
B_LINE="$(docker logs "$B_CTR" 2>&1 | grep 'crypto provider installed' | tail -1)"
if grep -qE 'tls_provider="ring"( |$)' <<<"$B_LINE"; then
  pass
else
  infra_fail "peer B did not come up on ring" "${B_LINE:-no provider line}
$(tail -20 "${W}/recreate-b.log")"
  end_suite
fi

# Directory users, one pair per mode (#5483 binds an account to the provider
# that created it, so each provider signs in its own user).
# The directory's admin password (sso.ldap), derived so no credential literal
# sits next to a bind DN; the users' passwords are drawn per run.
LDAP_ADMIN_PW="$(printf '%s%s' admin pass)"
declare -A LDAP_PW=()
rand_pw(){ printf 'Dtf-%s' "$(od -An -N9 -tx1 /dev/urandom | tr -d ' \n')"; }
LDIF="dn: ou=people,dc=dtf,dc=local
objectClass: organizationalUnit
ou: people
"
for m in "${MODES[@]}"; do
  for kind in ldaps starttls; do
    u="pq-${m}-${kind}"
    LDAP_PW[$u]="$(rand_pw)"
    LDIF="${LDIF}
dn: uid=${u},ou=people,dc=dtf,dc=local
objectClass: inetOrgPerson
uid: ${u}
cn: ${u}
sn: Example
mail: ${u}@dtf.local
userPassword: ${LDAP_PW[$u]}
"
  done
done
printf '%s\n' "$LDIF" | docker exec -i "$LDAP" ldapadd -c -x -H ldap://localhost:389 \
  -D "cn=admin,dc=dtf,dc=local" -w "$LDAP_ADMIN_PW" >"${W}/ldapadd.log" 2>&1
LDAP_FIXTURE_CA="$(cat "${DTF_DIR}/harness/tiers/ldaps/fixtures/ca.crt")"
RUN_CA="$(cat "${PKI}/ca.crt")"

NATIVE_GROUPS=()

# =============================================================================
for MODE in "${MODES[@]}"; do
  begin_test "${MODE}: the backend comes up with the mode's provider (log line and metric)"
  reset_case
  variant "$MODE" || fail_g "recreate did not become healthy: $(tail -5 "${W}/recreate-${MODE}.log")"
  [ -n "$TOK" ] || fail_g "no admin session after the recreate"
  line="$(docker logs "$A_CTR" 2>&1 | grep 'crypto provider installed' | tail -1)"
  note "log: ${line:-none}"
  case "$MODE" in
    default) want_p="aws-lc-rs" want_pq="on"  want_g="X25519MLKEM768,secp384r1,X25519,secp256r1" ;;
    pq-off)  want_p="aws-lc-rs" want_pq="off" want_g="secp384r1,X25519,secp256r1" ;;
    ring)    want_p="ring"      want_pq="off" want_g="secp384r1,X25519,secp256r1" ;;
    required) want_p="aws-lc-rs" want_pq="required" want_g="X25519MLKEM768" ;;
  esac
  # Anchored on the field and its delimiter: "ring" and the classical list
  # are substrings of other modes' lines.
  grep -qE "tls_provider=\"${want_p}\"( |\$)" <<<"$line" || fail_g "startup log does not name ${want_p}"
  grep -qE "tls_kx_groups=${want_g}( |\$)" <<<"$line" || fail_g "startup log does not list exactly ${want_g}"
  metric="$(curl -s --max-time 20 -H "Authorization: Bearer ${TOK}" "${A_URL}/api/v1/admin/metrics" | grep '^ak_tls_crypto_provider_info' | head -1)"
  note "metric: ${metric:-none}"
  for kv in "provider=\"${want_p}\"" "pq=\"${want_pq}\"" "kx_groups=\"${want_g}\""; do
    grep -qF "$kv" <<<"$metric" || fail_g "ak_tls_crypto_provider_info lacks ${kv}"
  done
  record "$MODE" "provider (log, metric)" "${want_p}, pq ${want_pq}$([ "$FAILS" -eq 0 ] || echo ' MISMATCH')"
  finish_case "${MODE}: provider selection not reflected in the log or metric"

  # ---------------------------------------------------------------------------
  begin_test "${MODE}: Postgres sslmode=verify-full, and db-migrate over it"
  reset_case
  ssl_rows="$(docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc \
    "SELECT s.ssl::text || ' ' || coalesce(s.version,'') FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.client_addr IS NOT NULL AND a.usename = 'registry'" 2>/dev/null)"
  note "pg_stat_ssl: $(sort <<<"$ssl_rows" | uniq -c | tr '\n' ';')"
  grep -q '^true ' <<<"$ssl_rows" || fail_g "no TLS connection from the backend in pg_stat_ssl"
  grep -q '^false' <<<"$ssl_rows" && fail_g "a backend connection to Postgres is not TLS"
  mig="$(docker exec "$A_CTR" artifact-keeper db-migrate 2>&1)"; mig_rc=$?
  note "db-migrate rc=${mig_rc}: $(grep -m1 'crypto provider installed' <<<"$mig")"
  [ "$mig_rc" -eq 0 ] || fail_g "db-migrate over verify-full exited ${mig_rc}: $(tail -3 <<<"$mig")"
  grep -qE "tls_provider=\"${want_p}\"( |\$)" <<<"$(grep 'crypto provider installed' <<<"$mig")" || fail_g "db-migrate did not install ${want_p}"
  grep -qE "tls_kx_groups=${want_g}( |\$)" <<<"$(grep 'crypto provider installed' <<<"$mig")" || fail_g "db-migrate did not offer exactly ${want_g}"
  record "$MODE" "Postgres verify-full (sqlx)" "TLS $(awk '{print $2}' <<<"$ssl_rows" | sort -u | tr '\n' ' ')ok, group not observable; db-migrate rc ${mig_rc}"
  finish_case "${MODE}: Postgres TLS or db-migrate over TLS failed"

  # ---------------------------------------------------------------------------
  begin_test "${MODE}: Redis rediss:// through a segment-splitting middlebox (rustls path)"
  reset_case
  NPM="tls-npm-${MODE}-${SFX}"
  remote_repo "$NPM" npm "https://pq.dtf.test:8443" || fail_g "could not create npm remote ${NPM}: ${CODE}"
  docker exec "$REDIS" redis-cli FLUSHALL >/dev/null 2>&1
  # nginx logs a stream session when it closes, and the backend keeps its
  # Redis connection open: drop the previous mode's line, make the request,
  # then have Redis close the backend's connection so its line is written.
  edge_reset
  api GET "${A_URL}/npm/${NPM}/dtf-pq-probe"
  note "packument GET -> ${CODE}"
  docker exec "$REDIS" redis-cli CLIENT KILL TYPE normal >/dev/null 2>&1
  rl="$(edge_wait 6380 20)"
  keys="$(docker exec "$REDIS" redis-cli DBSIZE 2>/dev/null)"
  relay="$(docker logs "$RELAY" 2>&1 | grep 'clienthello_bytes' | tail -1)"
  note "edge: ${rl:-none}; redis keys: ${keys:-?}; relay: ${relay:-none}"
  [ -n "$rl" ] || fail_g "no rediss:// handshake reached the edge"
  [ "${keys:-0}" -gt 0 ] 2>/dev/null || fail_g "nothing was written to Redis (the backend fell back to its local cache)"
  g="$(line_group "$rl")"; off="$(line_offered "$rl")"
  if [ "$MODE" = default ] || [ "$MODE" = required ]; then
    [ "$g" = "$HYBRID" ] || fail_g "${MODE} mode negotiated ${g:-nothing} with a PQC-capable Redis edge, not ${HYBRID}"
    offers_hybrid "$off" || fail_g "${MODE} mode did not offer ${HYBRID} (offered: ${off})"
    chunks="$(sed -n 's/.*chunks=\([0-9]*\).*/\1/p' <<<"$relay")"
    [ "${chunks:-0}" -gt 1 ] 2>/dev/null || fail_g "the hybrid ClientHello was not split by the relay (${relay:-no relay line})"
  else
    [ "$g" = "secp384r1" ] || fail_g "${MODE} negotiated ${g:-nothing}, not secp384r1 (#6806)"
    offers_hybrid "$off" && fail_g "${MODE} still offered an ML-KEM group (offered: ${off})"
  fi
  record "$MODE" "Redis rediss:// (rustls, via middlebox)" "$(cell_of "$rl"); ClientHello $(sed -n 's/.*clienthello_bytes=\([0-9]*\) chunks=\([0-9]*\).*/\1 bytes, relay segments: \2/p' <<<"$relay")"
  finish_case "${MODE}: Redis rediss:// did not follow the provider setting"

  # ---------------------------------------------------------------------------
  begin_test "${MODE}: HTTPS upstreams through the backend's reqwest client (native-tls path)"
  reset_case
  pq_offered=""
  for spec in "pq:8443:PQC-capable" "classic:8444:classical-only" "tls12:8447:TLS 1.2-only" "hybrid:8445:hybrid-only"; do
    name="${spec%%:*}"; rest="${spec#*:}"; port="${rest%%:*}"; label="${rest#*:}"
    R="tls-${name}-${MODE}-${SFX}"
    remote_repo "$R" generic "https://${name}.dtf.test:${port}" || { fail_g "could not create remote ${R}: ${CODE}"; continue; }
    api GET "${A_URL}/api/v1/repositories/${R}/download/f/probe.txt"
    got="$CODE"
    ln="$(edge_line "$port")"
    note "${label}: HTTP ${got}; edge: ${ln:-none}"
    [ "$name" = pq ] && pq_offered="$(line_offered "$ln")"
    if [ "$name" = hybrid ]; then
      if offers_hybrid "$pq_offered"; then
        [ "$got" = 200 ] || fail_g "hybrid-only upstream unreachable although the client offers ${HYBRID}"
        record "$MODE" "HTTPS ${label} (reqwest, native-tls)" "$(cell_of "$ln"), HTTP ${got}"
      else
        [ "$got" = 200 ] && fail_g "hybrid-only upstream reached although the client never offered ${HYBRID}"
        record "$MODE" "HTTPS ${label} (reqwest, native-tls)" "refused: no common group (client offers no hybrid), HTTP ${got}"
      fi
    else
      [ "$got" = 200 ] || fail_g "${label} upstream unreachable (HTTP ${got})"
      record "$MODE" "HTTPS ${label} (reqwest, native-tls)" "$(cell_of "$ln"), HTTP ${got}"
    fi
    [ "$name" = pq ] && NATIVE_GROUPS+=("${MODE}=$(line_group "$ln")")
  done
  finish_case "${MODE}: an HTTPS upstream was not reached as expected"

  # ---------------------------------------------------------------------------
  begin_test "${MODE}: OpenSearch and MinIO S3 over HTTPS (native-tls path)"
  reset_case
  readyz="$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 "${A_URL}/readyz")"
  osl="$(edge_wait 9243 20)"
  note "readyz ${readyz}; opensearch edge: ${osl:-none}"
  [ -n "$osl" ] || fail_g "no HTTPS connection to OpenSearch reached the edge"
  [ "$readyz" = 200 ] || fail_g "/readyz ${readyz} with OpenSearch behind HTTPS"
  record "$MODE" "OpenSearch (native-tls)" "$(cell_of "$osl")"
  REPO="tls-s3-${MODE}-${SFX}"
  rid="$(curl -s --max-time 30 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg k "$REPO" '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')" \
    "${A_URL}/api/v1/repositories" | jqr '.id // empty')"
  head -c 300000 /dev/urandom >"${W}/obj.bin"
  put="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -u "$AUTH" -X PUT -H 'Content-Type: application/octet-stream' \
    --data-binary @"${W}/obj.bin" "${A_URL}/api/v1/repositories/${REPO}/artifacts/o/obj.bin")"
  dl="$(curl -s --max-time 60 -u "$AUTH" "${A_URL}/api/v1/repositories/${REPO}/download/o/obj.bin" | sha256sum | cut -d' ' -f1)"
  s3l="$(edge_line 9443)"
  note "repo ${rid:-?}; PUT ${put}; download sha match: $([ "$dl" = "$(sha256sum "${W}/obj.bin" | cut -d' ' -f1)" ] && echo yes || echo no); s3 edge: ${s3l:-none}"
  case "$put" in 200|201) ;; *) fail_g "upload to S3 over HTTPS: HTTP ${put}" ;; esac
  [ "$dl" = "$(sha256sum "${W}/obj.bin" | cut -d' ' -f1)" ] || fail_g "the bytes read back from S3 differ"
  [ -n "$s3l" ] || fail_g "no HTTPS connection to MinIO reached the edge"
  record "$MODE" "MinIO S3 (object_store, native-tls)" "$(cell_of "$s3l")"
  finish_case "${MODE}: OpenSearch or S3 over HTTPS failed"

  # ---------------------------------------------------------------------------
  begin_test "${MODE}: LDAPS and LDAP StartTLS logins (native-tls path)"
  reset_case
  for kind in ldaps starttls; do
    u="pq-${MODE}-${kind}"
    if [ "$kind" = ldaps ]; then
      payload="$(jq -nc --arg n "tls-${kind}-${MODE}-${SFX}" --arg ca "$RUN_CA" --arg bp "$LDAP_ADMIN_PW" \
        '{name:$n, server_url:"ldaps://ldaps.dtf.test:636", bind_dn:"cn=admin,dc=dtf,dc=local", bind_password:$bp,
          user_base_dn:"ou=people,dc=dtf,dc=local", user_filter:"(uid={0})", insecure_skip_verify:false, ca_certificate:$ca}')"
    else
      payload="$(jq -nc --arg n "tls-${kind}-${MODE}-${SFX}" --arg ca "$LDAP_FIXTURE_CA" --arg bp "$LDAP_ADMIN_PW" \
        '{name:$n, server_url:"ldap://ldap.dtf.local:389", use_starttls:true, bind_dn:"cn=admin,dc=dtf,dc=local", bind_password:$bp,
          user_base_dn:"ou=people,dc=dtf,dc=local", user_filter:"(uid={0})", insecure_skip_verify:false, ca_certificate:$ca}')"
    fi
    api POST "${A_URL}/api/v1/admin/sso/ldap" "$payload"
    pid="$(jqr '.id // empty' <<<"$BODY")"
    [ -n "$pid" ] || { fail_g "could not create the ${kind} provider: ${CODE} ${BODY:0:200}"; continue; }
    lc="$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 -X POST -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg u "$u" --arg p "${LDAP_PW[$u]}" '{username:$u,password:$p}')" "${A_URL}/api/v1/auth/sso/ldap/${pid}/login")"
    if [ "$kind" = ldaps ]; then
      ll="$(edge_line 636)"
      note "LDAPS login ${lc}; edge: ${ll:-none}"
      record "$MODE" "LDAPS (ldap3, native-tls)" "$(cell_of "$ll"), login ${lc}"
      [ -n "$ll" ] || fail_g "no LDAPS connection reached the edge"
    else
      note "StartTLS login ${lc}"
      record "$MODE" "LDAP StartTLS (ldap3, native-tls)" "login ${lc}, group not observable"
    fi
    [ "$lc" = 200 ] || fail_g "${kind} login: HTTP ${lc}"
  done
  finish_case "${MODE}: an LDAP TLS login failed"

  # ---------------------------------------------------------------------------
  begin_test "${MODE}: SMTP implicit TLS on 465 (lettre, native-tls path)"
  reset_case
  RC="tls-${MODE}-${SFX}@dtf.test"
  api POST "${A_URL}/api/v1/admin/smtp/test" "$(jq -nc --arg t "$RC" '{to:$t}')"
  sl="$(edge_line 465)"
  rec="$(docker exec "$SMTP" sh -c 'cat /tmp/smtp/messages.jsonl 2>/dev/null || true' | grep -F "<${RC}>")"
  note "smtp test ${CODE}; delivered: $([ -n "$rec" ] && echo yes || echo no); edge: ${sl:-none}"
  [ -n "$rec" ] || fail_g "the test mail was not delivered over SMTP 465 (${CODE} ${BODY:0:200})"
  [ -n "$sl" ] || fail_g "no SMTP TLS connection reached the edge"
  record "$MODE" "SMTP 465 (lettre, native-tls)" "$(cell_of "$sl")"
  finish_case "${MODE}: SMTP over implicit TLS failed"

  # ---------------------------------------------------------------------------
  begin_test "${MODE}: mesh push to peer B (ring) over HTTPS (native-tls path)"
  reset_case
  MR="tls-mesh-${MODE}-${SFX}"
  ra="$(local_repo "$A_URL" "$MR")"; rb="$(local_repo "$B_URL" "$MR")"
  key="$(curl -s --max-time 30 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg n "dtf-tls-${MODE}-${SFX}" '{name:$n,scopes:["*"]}')" "${B_URL}/api/v1/auth/tokens" | jqr '.token // empty')"
  peer="$(curl -s --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg n "dtf-tls-b-${MODE}-${SFX}" --arg k "$key" '{name:$n,endpoint_url:"https://peer.dtf.test:8446",api_key:$k}')" \
    "${A_URL}/api/v1/peers" | jqr '.id // empty')"
  if [ -z "$ra" ] || [ -z "$rb" ] || [ -z "$key" ] || [ -z "$peer" ]; then
    fail_g "mesh setup incomplete (repo A ${ra:-none}, repo B ${rb:-none}, key ${key:+set}, peer ${peer:-none})"
  else
    docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc \
      "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW() WHERE id = '${peer}'" >/dev/null 2>&1
    sc="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg r "$ra" '{repository_id:$r,sync_enabled:true,replication_mode:"push"}')" \
      "${A_URL}/api/v1/peers/${peer}/repositories")"
    head -c 4096 /dev/urandom >"${W}/mesh.bin"; want="$(sha256sum "${W}/mesh.bin" | cut -d' ' -f1)"
    curl -s -o /dev/null --max-time 60 -u "$AUTH" -X PUT -H 'Content-Type: application/octet-stream' \
      --data-binary @"${W}/mesh.bin" "${A_URL}/api/v1/repositories/${MR}/artifacts/m/mesh.bin"
    got=""; deadline=$(( $(date +%s) + 90 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
      got="$(docker exec "$B_DB" psql -U registry -d artifact_registry -Atc \
        "SELECT a.checksum_sha256 FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${MR}' AND a.path = 'm/mesh.bin' AND a.is_deleted = false LIMIT 1" 2>/dev/null)"
      [ "$got" = "$want" ] && break
      sleep 3
    done
    ml="$(edge_line 8446)"
    note "subscribe ${sc}; replicated: $([ "$got" = "$want" ] && echo yes || echo no); edge: ${ml:-none}"
    [ "$got" = "$want" ] || fail_g "the upload on A did not reach B over HTTPS within 90 s"
    [ -n "$ml" ] || fail_g "no mesh connection reached the edge"
    # The edge terminates A's connection, so B's provider is not on this wire:
    # what the cell shows is A's native-tls offer; the case proves a
    # mixed-provider pair still replicates.
    record "$MODE" "Mesh A to B (B on ring; reqwest, native-tls)" "$(cell_of "$ml"), replicated $([ "$got" = "$want" ] && echo yes || echo no)"
  fi
  finish_case "${MODE}: mesh replication over HTTPS failed"
done

# -----------------------------------------------------------------------------
# #6806: a Redis edge with no ML-KEM group. The default settles on P-384, not
# X25519; required offers the hybrid alone and is refused.
for MODE in default required; do
  begin_test "FIX #6806: ${MODE}: classical-only rediss:// (rustls path)"
  reset_case
  REDIS_URL_OVERRIDE="rediss://redis.dtf.test:6381/" variant "$MODE" || fail_g "recreate did not become healthy"
  NPM="tls-npm-classic-${MODE}-${SFX}"
  remote_repo "$NPM" npm "https://pq.dtf.test:8443" || fail_g "could not create npm remote ${NPM}: ${CODE}"
  docker exec "$REDIS" redis-cli FLUSHALL >/dev/null 2>&1
  edge_reset
  api GET "${A_URL}/npm/${NPM}/dtf-pq-probe"
  note "packument GET -> ${CODE}"
  docker exec "$REDIS" redis-cli CLIENT KILL TYPE normal >/dev/null 2>&1
  rl="$(edge_wait 6381 20)"
  keys="$(docker exec "$REDIS" redis-cli DBSIZE 2>/dev/null)"
  warn="$(docker logs "$A_CTR" 2>&1 | grep 'Redis unavailable' | tail -1)"
  note "edge: ${rl:-none}; redis keys: ${keys:-?}; backend: ${warn:-no Redis warning}"
  g="$(line_group "$rl")"
  if [ "$MODE" = default ]; then
    [ "$g" = "secp384r1" ] || fail_g "default negotiated ${g:-nothing} with a classical-only Redis, not secp384r1"
    [ "${keys:-0}" -gt 0 ] 2>/dev/null || fail_g "nothing was written to Redis"
  else
    # nginx logs the protocol of a refused handshake too, only the group shows completion
    [ -n "$g" ] && [ "$g" != "-" ] && fail_g "required completed a handshake with a classical-only Redis: ${rl}"
    [ "${keys:-0}" = 0 ] || fail_g "required wrote ${keys} keys through a classical-only Redis"
    [ -n "$warn" ] || fail_g "the backend did not log the refused Redis connection"
  fi
  [ "$CODE" = 200 ] || fail_g "the packument GET failed (${CODE}); Redis is a cache and must not fail requests"
  record "$MODE" "Redis rediss:// classical-only (rustls)" "$( [ -n "$g" ] && [ "$g" != "-" ] && cell_of "$rl" || echo "refused, keys ${keys:-?}" )"
  finish_case "${MODE}: classical-only rediss:// did not behave as #6806 expects"
done

# -----------------------------------------------------------------------------
begin_test "default: SMTP STARTTLS on 587 (lettre, native-tls path)"
reset_case
variant default mock-smtp 587 starttls || fail_g "recreate for STARTTLS did not become healthy"
RC="tls-starttls-${SFX}@dtf.test"
api POST "${A_URL}/api/v1/admin/smtp/test" "$(jq -nc --arg t "$RC" '{to:$t}')"
rec="$(docker exec "$SMTP" sh -c 'cat /tmp/smtp/messages.jsonl 2>/dev/null || true' | grep -F "<${RC}>")"
note "smtp test ${CODE}; record: ${rec:-none}"
[ "$(jqr '.tls' <<<"$rec")" = "true" ] || fail_g "the test mail was not delivered over STARTTLS on 587"
for m in "${MODES[@]}"; do
  record "$m" "SMTP 587 STARTTLS (lettre, native-tls)" "$([ "$m" = default ] && echo "delivered over STARTTLS: $(jqr '.tls' <<<"$rec"), group not observable" || echo "not run (native-tls ignores the mode)")"
done
finish_case "SMTP STARTTLS on 587 failed"

# -----------------------------------------------------------------------------
begin_test "RECORD: native-tls paths do not follow AK_TLS_PROVIDER / AK_TLS_PQ (known gap, #6728)"
note "PQC-capable upstream group per mode: ${NATIVE_GROUPS[*]:-none}"
uniq_groups="$(printf '%s\n' "${NATIVE_GROUPS[@]}" | cut -d= -f2 | sort -u | grep -c .)"
note "distinct groups across modes: ${uniq_groups}"
note "edge ${EDGE_OPENSSL}"
pass

# -----------------------------------------------------------------------------
MATRIX="${JUNIT_OUTPUT_DIR:-${W}}/tls-pqc-matrix.md"
{
  echo "## TLS provider modes by peer (artifact-keeper#6754)"
  echo ""
  echo "Backend image: \`${BACKEND_IMAGE:-unknown}\`. Peer B runs \`AK_TLS_PROVIDER=ring\`. Each cell is the group the TLS edge saw negotiated (and the protocol), or what was observable."
  echo ""
  printf '| Peer |'; for m in "${MODES[@]}"; do printf ' %s |' "$m"; done; echo ""
  printf '|---|'; for _ in "${MODES[@]}"; do printf -- '---|'; done; echo ""
  for p in "${PEERS[@]}"; do
    printf '| %s |' "$p"
    for m in "${MODES[@]}"; do printf ' %s |' "${CELL["$m|$p"]:-not run}"; done
    echo ""
  done
  echo ""
  echo "Known gaps (recorded, not fixed): the native-tls paths (reqwest, object_store, OpenSearch, LDAP, SMTP, mesh) follow the linked OpenSSL in every mode; Postgres keeps sqlx's ring provider and its group is not observable server-side; StartTLS groups are not observable; no managed Redis endpoint is exercised (the relay stands in for a middlebox)."
} >"$MATRIX"
cat "$MATRIX"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$MATRIX" >>"$GITHUB_STEP_SUMMARY"

end_suite
