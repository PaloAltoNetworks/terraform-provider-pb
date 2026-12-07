#!/usr/bin/env bash
# Print the import blocks for one policy type: its rules, its sections and its
# positions. Usage: ./export.sh <sign-in|security|access-and-data|customization>
# Needs curl, jq, and PB_CLIENT_ID, PB_CLIENT_SECRET, PB_TSG_ID in the environment.
set -euo pipefail

policy_type="${1:?usage: $0 <sign-in|security|access-and-data|customization>}"
prefix="pb_${policy_type//-/_}"
api="${PB_ENDPOINT:-https://api.sase.paloaltonetworks.com/seb-api}"

token=$(curl -sf -u "$PB_CLIENT_ID:$PB_CLIENT_SECRET" \
  -d grant_type=client_credentials -d scope="tsg_id:$PB_TSG_ID" \
  https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token | jq -r .access_token)

export_type() {
  curl -sf -H "Authorization: Bearer $token" \
    "$api/v1/policy/export?configurationVersion=draft&includeBaselineRules=false&resourceType=$1"
  echo
}

export_type "${prefix}_rule"
export_type "${prefix}_section"
export_type pb_policy_positions | awk -v RS= -v ORS='\n\n' -v id="\"$policy_type\"" 'index($0, id)'
