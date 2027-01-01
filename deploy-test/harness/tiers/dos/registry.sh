# Sourced by the dos and registry control tiers. Only use their disposable backend.
registry_checks() {
  local mode="$1" suffix="rl-${RUN_ID,,}" kind key body code api path retry
  local headers="${WORK_DIR}/registry.hdr" out="${WORK_DIR}/registry.json"
  local pypi="/pypi/$suffix-pypi/simple/" npm="/npm/$suffix-npm/sample"
  local blob="/v2/$suffix/blobs/sha256:$(printf '%064d' 0)"
  local -a identity=()
  begin_test "Registry content limits ($mode): PyPI, npm, OCI and handshake"
  for kind in pypi npm; do
    key="$suffix-$kind"
    body=$(jq -nc --arg k "$key" --arg f "$kind" \
      '{key:$k,name:$k,format:$f,repo_type:"local",is_public:true}')
    api="$BASE_URL/api/v1/repositories"
    if ! curl -fsS --max-time 10 -u "$ADMIN_USER:$ADMIN_PASS" -X POST \
        -H 'Content-Type: application/json' -d "$body" "$api" -o /dev/null; then
      fail "registry fixture creation failed for $kind"
      return
    fi
  done

  # No trusted proxy is configured. An anonymous client spends the IP
  # budget, and the same client's authenticated requests spend its own
  # principal budget. In both cases the content routes share one bucket.
  local who expected i
  for who in anonymous principal; do
    if [ "$who" = principal ]; then identity=(-u "$ADMIN_USER:$ADMIN_PASS"); fi
    i=0
    for path in "$pypi" "$npm" "$pypi" "$npm" "$blob"; do
      i=$((i + 1))
      expected=allow
      if [ "$i" -gt 2 ] && [ "$mode" != disabled ] &&
         { [ "$who" = anonymous ] || [ "$mode" != exempt ]; }; then
        expected=refuse
      fi
      code=$(curl -sS --max-time 10 "${identity[@]}" -D "$headers" -o "$out" \
        -w '%{http_code}' "$BASE_URL$path") || code=000
      if [ "$expected" = refuse ]; then
        retry=$(awk 'tolower($1)=="retry-after:" {print $2+0}' "$headers")
        if [ "$code" != 429 ] || ! [[ "$retry" =~ ^[1-9][0-9]*$ ]]; then
          fail "$who $path expected 429 and a positive Retry-After, got $code"
          return
        fi
        if [ "$path" = "$blob" ] && ! jq -e '.errors[0].code == "TOOMANYREQUESTS"' "$out" >/dev/null; then
          fail "$who OCI refusal lacks the registry error envelope"
          return
        fi
      elif [ "$code" != 200 ] && ! { [ "$path" != "$pypi" ] && [ "$code" = 404 ]; } &&
           ! { [ "$path" = "$blob" ] && [ "$code" = 401 ]; }; then
        fail "$who $path should pass the registry limiter, got $code"
        return
      fi
    done
  done
  for path in /v2/ '/v2/token?scope=repository:x/y:pull'; do
    code=$(curl -sS --max-time 10 -u "$ADMIN_USER:$ADMIN_PASS" -o /dev/null \
      -w '%{http_code}' "$BASE_URL$path") || code=000
    if [ "$code" != 200 ]; then
      fail "registry handshake $path answered $code after content requests"
      return
    fi
  done
  pass
}
