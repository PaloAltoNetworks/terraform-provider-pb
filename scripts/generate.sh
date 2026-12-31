#!/usr/bin/env bash
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

# Regenerate the schema/model layer from the committed OpenAPI spec.
# Produces internal/generated/ (per-resource packages with generated Schema and
# Model types). The hand-written CRUD under internal/provider is untouched.
#
# Reads the committed apispec.yml and writes the committed provider_code_spec.json.
# Nothing is fetched: to move to a newer spec, replace apispec.yml and re-run.
# apispec.yml carries hand edits marked "Hand edit" — re-apply them after replacing it.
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

# Progress labelling. Bump TOTAL_STEPS when you add or remove a step() call; the
# number each step prints is derived from a running counter, so steps never need
# renumbering by hand. A mismatch between TOTAL_STEPS and the number of step()
# calls is caught at the end.
TOTAL_STEPS=23
STEP=0
step() {
  STEP=$((STEP + 1))
  echo "[$STEP/$TOTAL_STEPS] $1"
}

if [ ! -f "$SPEC" ]; then
  echo "error: $SPEC not found in the repo root." >&2
  echo "It is the production OpenAPI spec and is committed; restore it from git." >&2
  exit 1
fi

step "yaml → json…"
# The transforms need pyyaml, which the system python usually lacks; keep a venv
# under $TMP so the pip install is paid once rather than on every run.
[ -d "$TMP/v" ] || python3 -m venv "$TMP/v"
"$TMP/v/bin/pip" -q install pyyaml >/dev/null 2>&1 || true
PY="$TMP/v/bin/python"
"$PY" "$TRANSFORMS/yaml_to_json.py" "$SPEC" "$TMP/spec.json"

# Steps 2-7 clone the spec into $TMP; apispec.yml itself is never written to.

step "mark the shared id/address arrays as sets…"
# These hold unique identifiers and the server sorts what it returns. A
# Terraform list is ordered, so that reordering fails the apply and never
# converges on refresh; a set has no order. Marked before the allOf flattening
# so one mark per schema covers every $ref to it.
"$PY" "$TRANSFORMS/unordered_arrays_as_sets.py" "$TMP/spec.json" "$TMP/spec-sets.json"

step "flatten allOf (codegen-prep)…"
"$PY" "$TRANSFORMS/flatten_allof.py" "$TMP/spec-sets.json" "$TMP/spec-flat.json"

step "split the type-parameterized applications endpoint into per-type paths…"
# The one /v1/applications/type/{type} surface refers to discriminated unions on
# every operation. Collapsing them would mix custom-only and private-only fields
# into one resource; instead synthesize a literal path per type wired to that
# type's own schema. Runs after flatten_allof so the per-type allOf schemas are
# already flat, and before the oneOf collapse so the union never reaches it.
"$PY" "$TRANSFORMS/split_application_types.py" "$TMP/spec-flat.json" "$TMP/spec-apps.json"

step "collapse discriminated oneOf → single object…"
# Must precede the IR step: tfplugingen-openapi drops the ENTIRE resource when it
# meets a oneOf, so one union under security_rule/customization_rule deletes them.
"$PY" "$TRANSFORMS/collapse_discriminated_oneof.py" "$TMP/spec-apps.json" "$TMP/spec-oneof.json"

step "align rule read schemas with the write shapes…"
# The API describes scope twice: PostScope (id arrays) on write, GetScope
# ({id,name} objects) on read. Left alone, a data source's scope could not be fed
# back into a resource. shared.EntityRefs already decodes both at runtime.
"$PY" "$TRANSFORMS/align_read_shapes.py" "$TMP/spec-oneof.json" "$TMP/spec-scoped.json"

step "flatten saas urls to a list of strings…"
# urls holds {url, strict_mode} objects on write and bare strings on read.
# strict_mode is never echoed, so Terraform cannot verify it; the provider sends
# true for every URL and the attribute is a plain string list.
"$PY" "$TRANSFORMS/flatten_saas_urls.py" "$TMP/spec-scoped.json" "$TMP/spec-urls.json"

step "give untyped properties a concrete type…"
# Same failure mode for a property with no `type` (Chromium policy values).
"$PY" "$TRANSFORMS/type_untyped.py" "$TMP/spec-urls.json" "$TMP/spec-ready.json"

step "tfplugingen-openapi → ${IR}…"
tfplugingen-openapi generate --config generator_config.yml --output "$IR" "$TMP/spec-ready.json"

# The remaining steps edit $IR in place; the tfplugingen-openapi step above
# rewrites it from scratch each run.

step "sanitize IR: escape Go keywords + de-dup nested type names…"
# Works around tfplugingen-framework #76/#77 (reserved-keyword crash) and
# #152/#156/#216 (duplicate nested type names) by appending '_' to offending
# attribute names. The trailing '_' is collapsed by convert.snakeToCamel, so the
# API wire key is unchanged.
"$PY" "$TRANSFORMS/escape_go_keywords.py" "$IR" "$IR" "$TMP/dedup_renames.json"

step "honor writeOnly: force write-only attributes to plain Optional…"
# tfplugingen-openapi drops the spec's `writeOnly` flag, so a write-only field is
# emitted computed_optional (sometimes with a Default) — irreconcilable with its
# absent read-back ("inconsistent result after apply" once configured). Re-read the
# flag from the pre-IR spec and strip computed+default.
"$PY" "$TRANSFORMS/honor_write_only.py" "$TMP/spec-ready.json" "$IR" "$IR"

step "make each individual control plain Optional…"
# A control the practitioner omits is not returned by the API, so Computed is a
# claim the server never honours. Left computed_optional, every unconfigured
# control plans unknown and the plan never settles.
"$PY" "$TRANSFORMS/optionalize_controls.py" "$IR" "$IR"

step "make device group attributes and each posture check plain Optional…"
# The same claim for device_group's checks, which live under `attributes` rather
# than a controls container. Fields inside a check keep what the generator gave them.
"$PY" "$TRANSFORMS/optionalize_device_group_attributes.py" "$IR" "$IR"

step "drop defaults the API does not honour…"
# A spec `default` becomes a Terraform Default and lands in the plan. Where the
# API does not return the same value, the apply fails its consistency check on a
# configuration that never mentioned the attribute.
"$PY" "$TRANSFORMS/strip_unreliable_defaults.py" "$IR" "$IR"

step "make device group fields plain Optional…"
# The server never fills a field the practitioner omits, so Computed leaves an omitted field unknown. A field with a default keeps it.
"$PY" "$TRANSFORMS/optionalize_device_group_fields.py" "$IR" "$IR"

step "soften conditionally-required attributes…"
# OpenAPI required means "required if the object is present"; Terraform Required
# means "always". Inside an optional parent the two differ, and the mismatch makes
# objchange treat a server-populated object as one the practitioner deleted, which
# triggers MarkComputedNilsAsUnknown across the whole resource.
"$PY" "$TRANSFORMS/soften_conditionally_required.py" "$IR" "$IR"

step "count string lengths in characters, as the API does…"
# The generator emits byte-counting length validators; the API counts characters,
# so a non-ASCII value the API accepted could fail the provider's validator.
"$PY" "$TRANSFORMS/utf8_length_validators.py" "$IR" "$IR"

step "compare scope IPs as CIDR blocks…"
# The API returns "1.1.1.1" as "1.1.1.1/32"; the CidrBlock element type makes the two semantically equal.
"$PY" "$TRANSFORMS/cidr_block_scope_ips.py" "$IR" "$IR"

step "flatten multi-line descriptions for docs rendering…"
"$PY" "$TRANSFORMS/fix_descriptions.py" "$IR" "$IR"

step "pretty-print the IR so its diff is reviewable…"
"$PY" "$TRANSFORMS/format_ir.py" "$IR" "$IR"

step "tfplugingen-framework → Go (no --package → per-resource pkgs)…"
rm -rf internal/generated && mkdir -p internal/generated
tfplugingen-framework generate all --input "$IR" --output internal/generated

step "restore attribute names the dedup pass suffixed…"
# The sanitize step renames the IR attribute to force a unique Go type, but the
# generator derives the Terraform attribute name from the same field — so without
# this the schema exposes win_, mac_os__ and custom_dialog_text_______________ to
# practitioners. Puts the names back; leaves the Go type names suffixed.
"$PY" "$TRANSFORMS/restore_attr_names.py" "$TMP/dedup_renames.json" internal/generated

step "carry the CidrBlock element type into the scope IP object types…"
# tfplugingen-framework puts a custom element type on the schema attribute but not on the parent object's
# AttributeTypes; left alone, the apply fails with "Invalid Object Attribute Type".
"$PY" "$TRANSFORMS/cidr_block_object_types.py" internal/generated

# Guard against TOTAL_STEPS drifting from the number of step() calls above.
if [ "$STEP" -ne "$TOTAL_STEPS" ]; then
  echo "error: ran $STEP step(s) but TOTAL_STEPS is $TOTAL_STEPS; update TOTAL_STEPS." >&2
  exit 1
fi

echo "✅ Generated schemas and models in internal/generated/"
echo "   Review the diff of $IR alongside it."
