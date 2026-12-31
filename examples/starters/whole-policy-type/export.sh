#!/usr/bin/env bash
# Print the import blocks for one policy type: its rules, its sections and its
# positions. Usage: ./export.sh <sign-in|security|access-and-data|customization>
# Needs curl and an access token in TOKEN. To get one, see
# https://pan.dev/sase/docs/access-tokens/
set -euo pipefail

policy_type="${1:?usage: $0 <sign-in|security|access-and-data|customization>}"
prefix="pb_${policy_type//-/_}"
api="${PB_ENDPOINT:-https://api.sase.paloaltonetworks.com/seb-api}"

token="${TOKEN:?set TOKEN to an access token, see https://pan.dev/sase/docs/access-tokens/}"

export_type() {
  curl -fsS -H "Authorization: Bearer $token" \
    "$api/v1/configuration-management/export-to-terraform?includeBaselineRules=false&resourceType=$1"
  echo
}

export_type "${prefix}_rule"
export_type "${prefix}_section"
export_type prismabrowser_policy_positions | awk -v RS= -v ORS='\n\n' -v id="\"$policy_type\"" 'index($0, id)'
