#!/usr/bin/env bash
# =============================================================================
# tiers/tree-virtual-members/oracle.sh  (artifact-keeper#7274)
#   A Virtual's tree and tree content read its members. See the manifest for
#   the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "tree-virtual-members-7274"
auth_admin
setup_workdir

SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_PUB="dtf-treepub-${SUF}"; R_PRIV="dtf-treepriv-${SUF}"; R_VIRT="dtf-treevirt-${SUF}"
FILE="example/v1/manifest.json"
SECRET="hidden/secret.txt"

cleanup() {
  local r
  for r in "$R_VIRT" "$R_PRIV" "$R_PUB"; do
    api_delete "/api/v1/repositories/${r}" >/dev/null 2>&1 || true
  done
}
add_exit_handler "cleanup"

# api METHOD PATH [BODY] -> http code, body in $WORK_DIR/api.out
api() {
  curl -s -o "${WORK_DIR}/api.out" -w '%{http_code}' --max-time 30 -X "$1" \
    -H "$(auth_header)" -H 'Content-Type: application/json' ${3:+-d "$3"} \
    "${BASE_URL}$2" 2>/dev/null || echo 000
}
upload() { # REPO PATH BYTES -> http code
  curl -s -o /dev/null -w '%{http_code}' --max-time 30 -X PUT -H "$(auth_header)" \
    --data-binary "$3" "${BASE_URL}/api/v1/repositories/$1/artifacts/$2" 2>/dev/null || echo 000
}
anon() { # PATH OUT -> http code, anonymous
  curl -s -o "$2" -w '%{http_code}' --max-time 30 "${BASE_URL}$1" 2>/dev/null || echo 000
}
names() { jq -r '[.nodes[]?.name] | sort | join(",")' "$1" 2>/dev/null; }
body() { head -c 400 "$1" 2>/dev/null | tr -d '\0'; }

# =============================================================================
begin_test "setup: a public and a private Generic Local with a file each, a public Generic Virtual over both"
ERR=""
for spec in "${R_PUB}:true" "${R_PRIV}:false"; do
  k="${spec%%:*}"; p="${spec##*:}"
  c=$(api POST /api/v1/repositories "$(jq -n --arg k "$k" --argjson p "$p" \
    '{key:$k, name:$k, format:"generic", repo_type:"local", is_public:$p}')")
  case "$c" in 2??) ;; *) ERR="${ERR} ${k}:${c}";; esac
done
c=$(api POST /api/v1/repositories "$(jq -n --arg k "$R_VIRT" \
  '{key:$k, name:$k, format:"generic", repo_type:"virtual", is_public:true}')")
case "$c" in 2??) ;; *) ERR="${ERR} virtual:${c}";; esac
for m in "${R_PUB}:1" "${R_PRIV}:2"; do
  c=$(api POST "/api/v1/repositories/${R_VIRT}/members" \
    "$(jq -nc --arg k "${m%%:*}" --argjson p "${m##*:}" '{member_key:$k,priority:$p}')")
  case "$c" in 2??) ;; *) ERR="${ERR} member-${m%%:*}:${c}";; esac
done
c=$(upload "$R_PUB" "$FILE" "manifest-${SUF}"); case "$c" in 2??) ;; *) ERR="${ERR} upload:${c}";; esac
c=$(upload "$R_PRIV" "$SECRET" "secret-${SUF}"); case "$c" in 2??) ;; *) ERR="${ERR} upload-secret:${c}";; esac
if [ -n "$ERR" ]; then infra_fail "setup failed:${ERR}"; end_suite; fi
pass

# =============================================================================
F="${WORK_DIR}/tree.json"; st=$(anon "/api/v1/tree?repository_key=${R_VIRT}&path=example/v1" "$F")
begin_test "FIX #7274: the Virtual's tree lists the member's file"
if [ "$st" = "200" ] && [ "$(names "$F")" = "manifest.json" ]; then pass
else fail "HTTP ${st}, nodes '$(names "$F")' (want manifest.json)" "$(body "$F")"; fi

F="${WORK_DIR}/content.out"; st=$(anon "/api/v1/tree/content?repository_key=${R_VIRT}&path=${FILE}" "$F")
begin_test "FIX #7274: tree content through the Virtual serves the member's bytes"
if [ "$st" = "200" ] && [ "$(cat "$F")" = "manifest-${SUF}" ]; then pass
else fail "HTTP ${st} (want 200 with the member's bytes)" "$(body "$F")"; fi

F="${WORK_DIR}/root.json"; st=$(anon "/api/v1/tree?repository_key=${R_VIRT}" "$F")
begin_test "CONTROL: a private member adds no node for an anonymous caller"
if [ "$st" = "200" ] && ! names "$F" | tr ',' '\n' | grep -qx hidden; then pass
else fail "HTTP ${st}, nodes '$(names "$F")'" "$(body "$F")"; fi

F="${WORK_DIR}/secret.out"; st=$(anon "/api/v1/tree/content?repository_key=${R_VIRT}&path=${SECRET}" "$F")
begin_test "CONTROL: a private member's path answers 404 through the Virtual"
if [ "$st" = "404" ] && ! grep -q "secret-${SUF}" "$F"; then pass
else fail "HTTP ${st} (want 404)" "$(body "$F")"; fi

end_suite
