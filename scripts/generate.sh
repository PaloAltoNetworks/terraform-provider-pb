#!/usr/bin/env bash
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

# Regenerate the schema/model layer from the committed OpenAPI spec.
# Produces internal/generated/ (per-resource packages with generated Schema and
# Model types). The hand-written CRUD under internal/provider is untouched.
#
# Two committed files belong to this pipeline:
#   apispec.yml              production's spec, exactly as published. Never written to.
#   provider_code_spec.json  the IR: written by tfplugingen-openapi, then edited
#                            in place by the IR transforms. Review its diff.
#
# Nothing is fetched. To move to a newer spec, replace apispec.yml and re-run.
#
# Requires: python3 and tfplugingen-openapi / tfplugingen-framework:
#   go install github.com/hashicorp/terraform-plugin-codegen-openapi/cmd/tfplugingen-openapi@latest
#   go install github.com/hashicorp/terraform-plugin-codegen-framework/cmd/tfplugingen-framework@latest
set -euo pipefail
cd "$(dirname "$0")/.."

SPEC="apispec.yml"
IR="provider_code_spec.json"
TMP="scripts/.tmp"
TRANSFORMS="scripts/transforms"
mkdir -p "$TMP"
export PATH="$HOME/go/bin:$PATH"

if [ ! -f "$SPEC" ]; then
  echo "error: $SPEC not found in the repo root." >&2
  echo "It is the production OpenAPI spec and is committed; restore it from git." >&2
  exit 1
fi

echo "[1/13] yaml → json…"
# The transforms need pyyaml, which the system python usually lacks; keep a venv
# under $TMP so the pip install is paid once rather than on every run.
[ -d "$TMP/v" ] || python3 -m venv "$TMP/v"
"$TMP/v/bin/pip" -q install pyyaml >/dev/null 2>&1 || true
PY="$TMP/v/bin/python"
"$PY" -c "import yaml,json; json.dump(yaml.safe_load(open('$SPEC')), open('$TMP/spec.json','w'))"

# Steps 2-5 rewrite the spec. Each writes a throwaway clone under $TMP, so
# apispec.yml stays as published and its diff only ever shows a real API change.

echo "[2/13] flatten allOf (codegen-prep)…"
"$PY" "$TRANSFORMS/flatten_allof.py" "$TMP/spec.json" "$TMP/spec-flat.json"

echo "[3/13] collapse discriminated oneOf → single object…"
# Must precede the IR step: tfplugingen-openapi drops the ENTIRE resource when it
# meets a oneOf, so one union under security_rule/customization_rule deletes them.
"$PY" "$TRANSFORMS/collapse_discriminated_oneof.py" "$TMP/spec-flat.json" "$TMP/spec-oneof.json"

echo "[4/13] align rule read schemas with the write shapes…"
# The API describes scope twice: PostScope (id arrays) on write, GetScope
# ({id,name} objects) on read. Left alone, a data source's scope could not be fed
# back into a resource. shared.EntityRefs already decodes both at runtime.
"$PY" "$TRANSFORMS/align_read_shapes.py" "$TMP/spec-oneof.json" "$TMP/spec-scoped.json"

echo "[5/13] give untyped properties a concrete type…"
# Same failure mode for a property with no `type` (Chromium policy values).
"$PY" "$TRANSFORMS/type_untyped.py" "$TMP/spec-scoped.json" "$TMP/spec-ready.json"

echo "[6/13] tfplugingen-openapi → ${IR}…"
tfplugingen-openapi generate --config generator_config.yml --output "$IR" "$TMP/spec-ready.json"

# Steps 7-11 edit $IR in place. Step 6 rewrites it from scratch on every run, so
# re-running cannot compound their edits.

echo "[7/13] sanitize IR: escape Go keywords + de-dup nested type names…"
# Works around tfplugingen-framework #76/#77 (reserved-keyword crash) and
# #152/#156/#216 (duplicate nested type names) by appending '_' to offending
# attribute names. The trailing '_' is collapsed by convert.snakeToCamel, so the
# API wire key is unchanged.
"$PY" "$TRANSFORMS/escape_go_keywords.py" "$IR" "$IR" "$TMP/dedup_renames.json"

echo "[8/13] honor writeOnly: force write-only attributes to plain Optional…"
# tfplugingen-openapi drops the spec's `writeOnly` flag, so a write-only field is
# emitted computed_optional (sometimes with a Default) — irreconcilable with its
# absent read-back ("inconsistent result after apply" once configured). Re-read the
# flag from the pre-IR spec and strip computed+default.
"$PY" "$TRANSFORMS/honor_write_only.py" "$TMP/spec-ready.json" "$IR" "$IR"

echo "[9/13] make each individual control plain Optional…"
# A control the practitioner omits is not returned by the API, so Computed is a
# claim the server never honours. Left computed_optional, every unconfigured
# control plans unknown and the plan never settles.
"$PY" "$TRANSFORMS/optionalize_controls.py" "$IR" "$IR"

echo "[10/13] soften conditionally-required attributes…"
# OpenAPI required means "required if the object is present"; Terraform Required
# means "always". Inside an optional parent the two differ, and the mismatch makes
# objchange treat a server-populated object as one the practitioner deleted, which
# triggers MarkComputedNilsAsUnknown across the whole resource.
"$PY" "$TRANSFORMS/soften_conditionally_required.py" "$IR" "$IR"

echo "[11/13] flatten multi-line descriptions for docs rendering…"
"$PY" "$TRANSFORMS/fix_descriptions.py" "$IR" "$IR"

echo "[12/13] tfplugingen-framework → Go (no --package → per-resource pkgs)…"
rm -rf internal/generated && mkdir -p internal/generated
tfplugingen-framework generate all --input "$IR" --output internal/generated

echo "[13/13] restore attribute names the dedup pass suffixed…"
# Step 7 renames the IR attribute to force a unique Go type, but the generator
# derives the Terraform attribute name from the same field — so without this the
# schema exposes win_, mac_os__ and custom_dialog_text_______________ to
# practitioners. Puts the names back; leaves the Go type names suffixed.
"$PY" "$TRANSFORMS/restore_attr_names.py" "$TMP/dedup_renames.json" internal/generated

echo "✅ Generated schemas and models in internal/generated/"
echo "   Review the diff of $IR alongside it."
