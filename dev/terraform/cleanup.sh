#!/usr/bin/env bash
# Delete leftover tf-test-* user groups from the staging tenant.
#
# A failed `terraform apply` can still have created the resource server-side (the
# POST succeeds, then the provider errors on state consistency). The orphan then
# makes every retry fail with the API's duplicate-name error, which it reports as
# the misleading "failed to create local group". Run this between test runs.
#
# Usage: ./cleanup.sh [name-prefix]     (default prefix: tf-test)
# Credentials are read from terraform.tfvars (gitignored).
set -euo pipefail
cd "$(dirname "$0")"

# Split on quotes and take the value; portable across BSD/GNU (BSD sed has no \s).
tfvar() { awk -F'"' -v k="$1" '$0 ~ "^[[:space:]]*"k"[[:space:]]*=" {print $2; exit}' terraform.tfvars; }

CLIENT_ID=$(tfvar client_id)
CLIENT_SECRET=$(tfvar client_secret)
TSG_ID=$(tfvar tsg_id)
ENDPOINT=$(tfvar endpoint)
AUTH_URL=$(tfvar auth_url)
PREFIX="${1:-tf-test}"

TOKEN=$(https --ignore-stdin -b -a "$CLIENT_ID:$CLIENT_SECRET" POST "$AUTH_URL" \
  grant_type==client_credentials scope=="tsg_id:$TSG_ID" | jq -r '.access_token')
[ -n "$TOKEN" ] && [ "$TOKEN" != "null" ] || { echo "failed to mint token" >&2; exit 1; }

cursor=""; found=0
for _ in $(seq 1 20); do
  if [ -z "$cursor" ]; then
    resp=$(https --ignore-stdin -b GET "$ENDPOINT/v1/user-groups" \
      "Authorization: Bearer $TOKEN" limit==100)
  else
    resp=$(https --ignore-stdin -b GET "$ENDPOINT/v1/user-groups" \
      "Authorization: Bearer $TOKEN" limit==100 cursor=="$cursor")
  fi

  while read -r id name; do
    [ -z "$id" ] && continue
    found=$((found + 1))
    echo "deleting $id ($name)"
    https --ignore-stdin -b DELETE "$ENDPOINT/v1/user-groups/$id" \
      "Authorization: Bearer $TOKEN" >/dev/null
  done < <(echo "$resp" | jq -r --arg p "$PREFIX" \
    '.data[]? | select(.name | startswith($p)) | "\(.id) \(.name)"')

  [ "$(echo "$resp" | jq -r '.pageInfo.hasNextPage')" = "true" ] || break
  cursor=$(echo "$resp" | jq -r '.pageInfo.cursor // ""')
done

echo "cleaned $found group(s) with prefix '$PREFIX'"
