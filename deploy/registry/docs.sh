#!/usr/bin/env bash
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

# Build the MkDocs site from the committed docs/ and publish it to
# https://terraform.dev-us.talon-sec.com/docs/.
#
# Usage: deploy/registry/docs.sh
# Requires uv; mkdocs-material is fetched by uvx and nothing is installed.
set -euo pipefail

BUCKET="pb-terraform-registry-dev-us"
HOST="terraform.dev-us.talon-sec.com"
export AWS_PROFILE="aws-talon-dev-us"

REPO_ROOT="$(git rev-parse --show-toplevel)"
SCRIPT_DIR="$REPO_ROOT/deploy/registry"

WORK="$(mktemp -d /tmp/pbdocs.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

cp -R "$REPO_ROOT/docs" "$WORK/docs"
cp "$REPO_ROOT/CHANGELOG.md" "$WORK/docs/changelog.md"
cp "$SCRIPT_DIR/install.md" "$WORK/docs/install.md"
cp "$SCRIPT_DIR/mkdocs.yml" "$WORK/mkdocs.yml"
uvx --with mkdocs-material mkdocs build --strict --quiet -f "$WORK/mkdocs.yml"

aws s3 sync --quiet --delete "$WORK/site" "s3://$BUCKET/docs/"
aws s3 cp --quiet "$SCRIPT_DIR/index.html" "s3://$BUCKET/index.html"

DISTRIBUTION_ID="$(aws cloudfront list-distributions --output text \
  --query "DistributionList.Items[?Aliases.Items[0]=='$HOST'].Id")"
aws cloudfront create-invalidation --distribution-id "$DISTRIBUTION_ID" --paths "/docs/*" "/index.html" "/" \
  --query Invalidation.Id --output text

echo "docs published: https://$HOST/docs/"
