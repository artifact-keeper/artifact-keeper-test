#!/usr/bin/env bash
# =============================================================================
# harness/lib/mesh.sh - helpers for the three-instance mesh tiers (mesh-*)
# =============================================================================
# The nightly mesh lane (artifact-keeper#6120, .github/workflows/nightly-mesh.yml)
# runs its tiers on profiles peer.second-instance + peer.mesh-third-instance:
#
#   A  hub     `backend`          ${BASE_URL}                    db ${DB_CONTAINER}
#   B  peer    `peer-backend`     127.0.0.1:${TRIVY_PORT}        db ak-dtf<N>-peer-db
#   C  peer    `peer-c-backend`   127.0.0.1:${MESH_C_PORT}       db ak-dtf<N>-peer-c-db
#
# Source it from an oracle AFTER tests/lib/common.sh. Every helper guards its
# own failure (prints empty / 000) so a miss is a JUnit case, not an abort.
#
# HOW A HUB REACHES A PEER (backend services/sync_worker.rs): A's sync worker
# pushes and deletes with `Authorization: Bearer <api_key>`, the key the peer
# was registered with on A, and the peer authenticates it as one of its own
# tokens. So the key is minted ON the peer (mesh_link does that), or every
# push is refused: the parked helm lane found the gate's mesh suites
# registering peers with made-up keys, which is why they never pass there.
# A's heartbeat probe (GET /api/v1/peers on the peer, same key) keeps the peer
# online; peer.mesh-third-instance runs it every 10 s.
# =============================================================================

# The oracles read these; shellcheck sees only this file.
# shellcheck disable=SC2034
MESH_SLOT="${DTF_SLOT:?}"
MESH_A="${BASE_URL:?}"
MESH_B="http://127.0.0.1:${TRIVY_PORT:?}"
MESH_C="http://127.0.0.1:${MESH_C_PORT:?}"
MESH_A_DB="${DB_CONTAINER:?}"
MESH_B_DB="ak-dtf${MESH_SLOT}-peer-db"
MESH_C_DB="ak-dtf${MESH_SLOT}-peer-c-db"
MESH_B_CTR="ak-dtf${MESH_SLOT}-peer-backend"
MESH_C_CTR="ak-dtf${MESH_SLOT}-peer-c-backend"
MESH_NET="ak-dtf${MESH_SLOT}-net"
MESH_AUTH="${ADMIN_USER:-admin}:${ADMIN_PASS:?}"
MESH_SUF="${RUN_ID##*-}-$$"

# url_of A|B|C, db_of A|B|C, inner_of B|C (the endpoint A registers)
mesh_url() { case "$1" in A) echo "$MESH_A" ;; B) echo "$MESH_B" ;; C) echo "$MESH_C" ;; esac; }
mesh_db()  { case "$1" in A) echo "$MESH_A_DB" ;; B) echo "$MESH_B_DB" ;; C) echo "$MESH_C_DB" ;; esac; }
mesh_inner() { case "$1" in A) echo "http://mesh-hub:8080" ;; B) echo "http://peer-backend:8080" ;; C) echo "http://peer-c-backend:8080" ;; esac; }

mesh_psql() { # A|B|C sql
  docker exec "$(mesh_db "$1")" psql -U registry -d artifact_registry -Atc "$2" 2>/dev/null || true
}

mesh_healthy() { curl -sf --max-time 10 "$(mesh_url "$1")/health" >/dev/null 2>&1; }
mesh_version() { curl -sf --max-time 10 "$(mesh_url "$1")/health" 2>/dev/null | jq -r '.version // empty' 2>/dev/null || true; }

mesh_repo_create() { # A|B|C key -> id
  local body
  body="$(jq -nc --arg k "$2" '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')"
  curl -sf --max-time 60 -u "$MESH_AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$body" "$(mesh_url "$1")/api/v1/repositories" 2>/dev/null | jq -r '.id // empty' 2>/dev/null || true
}

mesh_mint_key() { # A|B|C -> token (on that instance)
  curl -s --max-time 30 -u "$MESH_AUTH" -X POST -H 'Content-Type: application/json' \
    -d "{\"name\":\"dtf-mesh-${MESH_SUF}-$RANDOM\",\"scopes\":[\"*\"]}" "$(mesh_url "$1")/api/v1/auth/tokens" 2>/dev/null \
    | jq -r '.token // empty' 2>/dev/null || true
}

# mesh_link SRC DST -> id of DST's peer row on SRC (key minted on DST), set
# online on SRC. Empty on failure; the response is kept in $MESH_W/link-<SRC><DST>.
mesh_link() {
  local src="$1" dst="$2" key id
  key="$(mesh_mint_key "$dst")"
  [ -n "$key" ] || return 0
  id="$(curl -s --max-time 60 -u "$MESH_AUTH" -X POST -H 'Content-Type: application/json' \
    -d "{\"name\":\"dtf-mesh-${dst,,}-${MESH_SLOT}-${MESH_SUF}\",\"endpoint_url\":\"$(mesh_inner "$dst")\",\"api_key\":\"${key}\"}" \
    "$(mesh_url "$src")/api/v1/peers" 2>/dev/null | tee "${MESH_W:-/tmp}/link-${src}${dst}" | jq -r '.id // empty' 2>/dev/null || true)"
  [ -n "$id" ] || return 0
  # backoff_until is newer than some release images (the mixed-version
  # tier's peer); without it, set what that schema has.
  [ "$(mesh_psql "$src" "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW(), backoff_until = NULL WHERE id = '${id}'")" = "UPDATE 1" ] \
    || mesh_psql "$src" "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW() WHERE id = '${id}'" >/dev/null
  echo "$id"
}

mesh_subscribe() { # SRC peer_id repo_id mode [schedule] -> http code
  local body
  if [ -n "${5:-}" ]; then
    body="$(jq -nc --arg r "$3" --arg m "$4" --arg s "$5" '{repository_id:$r,sync_enabled:true,replication_mode:$m,replication_schedule:$s}')"
  else
    body="$(jq -nc --arg r "$3" --arg m "$4" '{repository_id:$r,sync_enabled:true,replication_mode:$m}')"
  fi
  curl -s -o /dev/null -w '%{http_code}' --max-time 60 -u "$MESH_AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$body" "$(mesh_url "$1")/api/v1/peers/$2/repositories" 2>/dev/null || echo 000
}

mesh_put() { # X repo path file -> http code
  curl -s -o /dev/null -w '%{http_code}' --max-time 60 -u "$MESH_AUTH" -X PUT \
    -H 'Content-Type: application/octet-stream' --data-binary @"$4" \
    "$(mesh_url "$1")/api/v1/repositories/$2/artifacts/$3" 2>/dev/null || echo 000
}

mesh_delete() { # X repo path -> http code
  curl -s -o /dev/null -w '%{http_code}' --max-time 60 -u "$MESH_AUTH" -X DELETE \
    "$(mesh_url "$1")/api/v1/repositories/$2/artifacts/$3" 2>/dev/null || echo 000
}

# sha256 of the live (not deleted) row on X, empty when there is none.
mesh_sha() { # X repo path
  mesh_psql "$1" "SELECT a.checksum_sha256 FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
                  WHERE r.key = '$2' AND a.path = '$3' AND a.is_deleted = false LIMIT 1"
}

# sha256 of the bytes X serves for repo/path (empty on any HTTP error): the
# row and the stored bytes must agree, not just the row.
mesh_download_sha() { # X repo path
  curl -sf --max-time 60 -u "$MESH_AUTH" "$(mesh_url "$1")/api/v1/repositories/$2/download/$3" 2>/dev/null \
    | sha256sum | cut -d' ' -f1 | grep -v '^e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855$' || true
}

mesh_file_sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

# Wait until X's live row for repo/path has sha WANT ("" = no live row).
mesh_wait_sha() { # X repo path want secs
  local deadline=$(( $(date +%s) + $5 ))
  while [ "$(mesh_sha "$1" "$2" "$3")" != "$4" ]; do
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep 3
  done
  return 0
}

# "<status>|<retry_count>/<max_retries>" of the newest sync task of a type for
# repo/path towards peer_id, on SRC.
mesh_task() { # SRC peer_id repo path type
  mesh_psql "$1" "SELECT st.status::text || '|' || st.retry_count || '/' || st.max_retries \
                  FROM sync_tasks st JOIN artifacts a ON a.id = st.artifact_id \
                  JOIN repositories r ON r.id = a.repository_id \
                  WHERE r.key = '$3' AND a.path = '$4' AND st.task_type = '$5' \
                    AND st.peer_instance_id = '$2' ORDER BY st.created_at DESC LIMIT 1"
}

mesh_peer_status() { # SRC peer_id
  mesh_psql "$1" "SELECT status::text FROM peer_instances WHERE id = '$2'"
}

mesh_wait_peer_status() { # SRC peer_id 'st1|st2' secs
  local deadline=$(( $(date +%s) + $4 )) st
  while :; do
    st="$(mesh_peer_status "$1" "$2")"
    [[ "|$3|" == *"|${st}|"* ]] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep 2
  done
}

mesh_rand_file() { head -c "${2:-4096}" /dev/urandom > "$1"; }

# Case bookkeeping shared by the oracles (the push-sync-partition-retry shape).
MESH_FAILS=0
MESH_DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; MESH_FAILS=$((MESH_FAILS+1)); MESH_DETAIL="${MESH_DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; MESH_DETAIL="${MESH_DETAIL}$1
"; }
reset_case(){ MESH_FAILS=0; MESH_DETAIL=""; }
finish_case(){ if [ "$MESH_FAILS" -eq 0 ]; then pass; else fail "$1" "$MESH_DETAIL"; fi; }

# mesh_setup_hub MODE [SCHEDULE] REPO... : every instance healthy, each REPO
# created on A, B and C, B and C registered on A with keys minted on them,
# and both subscribed to each REPO on A with MODE (push|mirror).
# Sets PEER_B, PEER_C (peer ids on A) and RID_A_<n> (repo ids on A, in
# argument order); returns the problems found in SETUP_ERR (empty = ready).
mesh_setup_hub() {
  local mode="$1" sched="$2" x r i=0 id c
  shift 2
  SETUP_ERR=""
  for x in A B C; do
    mesh_healthy "$x" || SETUP_ERR="${SETUP_ERR} instance ${x} not healthy at $(mesh_url "$x");"
  done
  [ -z "$SETUP_ERR" ] || return 0
  PEER_B="$(mesh_link A B)"; PEER_C="$(mesh_link A C)"
  [ -n "$PEER_B" ] || SETUP_ERR="${SETUP_ERR} registering B on A failed: $(head -c 300 "${MESH_W:-/tmp}/link-AB" 2>/dev/null);"
  [ -n "$PEER_C" ] || SETUP_ERR="${SETUP_ERR} registering C on A failed: $(head -c 300 "${MESH_W:-/tmp}/link-AC" 2>/dev/null);"
  for r in "$@"; do
    i=$((i+1))
    for x in A B C; do
      id="$(mesh_repo_create "$x" "$r")"
      [ -n "$id" ] || SETUP_ERR="${SETUP_ERR} create ${r} on ${x} failed;"
      [ "$x" = A ] && printf -v "RID_A_${i}" '%s' "$id"
    done
    id="$(eval "echo \"\${RID_A_${i}}\"")"
    for x in B C; do
      local pid; pid="$([ "$x" = B ] && echo "$PEER_B" || echo "$PEER_C")"
      [ -n "$pid" ] && [ -n "$id" ] || continue
      c="$(mesh_subscribe A "$pid" "$id" "$mode" "$sched")"
      [ "$c" = "200" ] || SETUP_ERR="${SETUP_ERR} subscribe ${x} to ${r} on A (${mode}) -> ${c};"
    done
  done
}
