#!/usr/bin/env bash
# artifact-keeper#7615. Only for a second import into the private repository
# this tier just created. Assess the exact request and reject any other plan.
# Arguments: JSON request helper, original create-job body, expected source key.
dtf_approve_migration_rerun() {
  local request="$1" body="$2" key="$3" job plan status approval i
  local base=/api/v1/migrations
  jq -e --arg key "$key" '
    .config.include_repos == [$key] and
    (.config.repo_mappings // {}) == {} and
    (.config.dry_run != true)' <<<"$body" >/dev/null || return 1
  job="$("$request" POST "$base" "$body" | jq -er '.id | select(type == "string" and length > 0)')" || return 1
  "$request" POST "$base/$job/assess" >/dev/null || return 1
  for ((i = 0; i < 90; i++)); do
    plan="$("$request" GET "$base/$job/assessment")" || return 1
    status="$(jq -er '.status' <<<"$plan")" || return 1
    case "$status" in
      ready|completed) break ;;
      assessing|pending) sleep 1 ;;
      *) return 1 ;;
    esac
  done
  case "$status" in ready|completed) ;; *) return 1 ;; esac
  approval="$(jq -er --arg key "$key" '
    [.repositories[] | select(.key == $key)] | select(length == 1) |
    .[0].destination |
    select(.key == $key and .decision == "reuse" and .visibility == "private"
           and .permissions_verified == false) |
    .reuse_fingerprint | select(type == "string" and test("^[0-9a-f]{64}$"))
  ' <<<"$plan")" || return 1
  jq -ec --arg key "$key" --arg approval "$approval" \
    '.config.approved_destinations = {($key): $approval}' <<<"$body"
}
