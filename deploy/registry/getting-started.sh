#!/usr/bin/env bash
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

# Zip deploy/registry/getting-started/ and publish it to
# https://terraform.dev-us.talon-sec.com/downloads/getting-started.zip, the
# template linked from the getting-started guide.
#
# Usage: deploy/registry/getting-started.sh
set -euo pipefail

BUCKET="pb-terraform-registry-dev-us"
HOST="terraform.dev-us.talon-sec.com"
KEY="downloads/getting-started.zip"
export AWS_PROFILE="aws-talon-dev-us"

REPO_ROOT="$(git rev-parse --show-toplevel)"

WORK="$(mktemp -d /tmp/pbtemplate.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# -X drops macOS extended attributes, so the archive holds only the template files.
(cd "$REPO_ROOT/deploy/registry" && zip -q -r -X "$WORK/getting-started.zip" getting-started)

aws s3 cp --quiet "$WORK/getting-started.zip" "s3://$BUCKET/$KEY" --content-type application/zip

DISTRIBUTION_ID="$(aws cloudfront list-distributions --output text \
  --query "DistributionList.Items[?Aliases.Items[0]=='$HOST'].Id")"
aws cloudfront create-invalidation --distribution-id "$DISTRIBUTION_ID" --paths "/$KEY" \
  --query Invalidation.Id --output text

echo "template published: https://$HOST/$KEY"
