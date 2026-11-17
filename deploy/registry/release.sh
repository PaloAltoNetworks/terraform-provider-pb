#!/usr/bin/env bash
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

# Build, sign and publish one provider version to the temporary registry at
# https://terraform.dev-us.talon-sec.com.
#
# Usage: deploy/registry/release.sh v0.1.0-alpha
#
# The tag must already exist locally; it is built from a clean worktree, so
# uncommitted and untracked files never reach the release. Do not push the tag:
# that triggers .github/workflows/release.yml.
set -euo pipefail

TAG="${1:?usage: release.sh <tag, e.g. v0.1.0-alpha>}"
VERSION="${TAG#v}"
BUCKET="pb-terraform-registry-dev-us"
HOST="terraform.dev-us.talon-sec.com"
KEY_PARAMETERS="/pb-terraform-registry/signing-key"
export AWS_PROFILE="aws-talon-dev-us"

REPO_ROOT="$(git rev-parse --show-toplevel)"
SCRIPT_DIR="$REPO_ROOT/deploy/registry"
cd "$REPO_ROOT"

git rev-parse --verify --quiet "refs/tags/$TAG" >/dev/null || { echo "tag $TAG does not exist: git tag $TAG <commit>"; exit 1; }

# A published version must never change: users' .terraform.lock.hcl pins its checksums.
if aws s3 ls "s3://$BUCKET/releases/$VERSION/" >/dev/null 2>&1; then
  echo "$VERSION is already published; tag a new version instead"
  exit 1
fi

# Short path: gpg-agent's socket path has a length limit that macOS temp dirs exceed.
WORK="$(mktemp -d /tmp/pbrel.XXXXXX)"
export GNUPGHOME="$WORK/gnupg"
cleanup() {
  gpgconf --kill gpg-agent 2>/dev/null || true
  git -C "$REPO_ROOT" worktree remove --force "$WORK/src" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -m 700 "$GNUPGHOME" "$WORK/key"
for name in private passphrase public fingerprint; do
  aws ssm get-parameter --with-decryption --name "$KEY_PARAMETERS/$name" --query Parameter.Value --output text > "$WORK/key/$name"
done
echo "pinentry-mode loopback" > "$GNUPGHOME/gpg.conf"
echo "passphrase-file $WORK/key/passphrase" >> "$GNUPGHOME/gpg.conf"
gpg --batch --quiet --import "$WORK/key/private"
FINGERPRINT="$(cat "$WORK/key/fingerprint")"

git worktree add --quiet --detach "$WORK/src" "$TAG"
(cd "$WORK/src" && GPG_FINGERPRINT="$FINGERPRINT" goreleaser release --clean --skip=publish,announce)
DIST="$WORK/src/dist"

EXISTING_VERSIONS=""
if aws s3 cp --quiet "s3://$BUCKET/v1/providers/paloaltonetworks/pb/versions" "$WORK/versions.json"; then
  EXISTING_VERSIONS="$WORK/versions.json"
fi
(cd "$WORK/src" && python3 -I "$SCRIPT_DIR/gen_registry.py" "$DIST" "$WORK/key/public" "$FINGERPRINT" "$EXISTING_VERSIONS" "$WORK/registry")

aws s3 cp --quiet --recursive "$DIST" "s3://$BUCKET/releases/$VERSION/" \
  --exclude "*" --include "*.zip" --include "*_SHA256SUMS" --include "*_SHA256SUMS.sig" --include "*_manifest.json"
# The protocol files have no extension, and Terraform rejects them unless served as JSON.
aws s3 cp --quiet --recursive "$WORK/registry" "s3://$BUCKET/" --content-type application/json

DISTRIBUTION_ID="$(aws cloudfront list-distributions --output text \
  --query "DistributionList.Items[?Aliases.Items[0]=='$HOST'].Id")"
aws cloudfront create-invalidation --distribution-id "$DISTRIBUTION_ID" --paths "/.well-known/*" "/v1/*" \
  --query Invalidation.Id --output text

echo "published $VERSION: source = \"$HOST/paloaltonetworks/pb\", version = \"$VERSION\""
