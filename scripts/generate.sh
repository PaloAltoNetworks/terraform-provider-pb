#!/bin/bash
# Generate provider schemas and models from the OpenAPI spec.
# Produces internal/generated/ (per-resource packages with generated Schema and Model types).
#
# Requires: tfplugingen-openapi and tfplugingen-framework in $PATH.
# Install with: go install github.com/hashicorp/terraform-plugin-codegen-openapi@latest
#               go install github.com/hashicorp/terraform-plugin-codegen-framework@latest
#
# Spec source: configurable via PB_SPEC_URL (default: production).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TRANSFORMS="$ROOT/scripts/generate/transforms"
TEMP_DIR="$(mktemp -d)"
trap "rm -rf $TEMP_DIR" EXIT

# Spec source (configurable; default production).
SPEC_URL="${PB_SPEC_URL:-https://idm.sase.paloaltonetworks.com/oas-mtls-federated}"

echo "[1/5] Fetch OpenAPI spec..."
https --ignore-stdin -b GET "$SPEC_URL" > "$TEMP_DIR/spec.yaml"

echo "[2/5] Convert yaml → json..."
python3 -c "import yaml, json; json.dump(yaml.safe_load(open('$TEMP_DIR/spec.yaml')), open('$TEMP_DIR/spec.json','w'))"

echo "[3/5] Flatten allOf..."
python3 "$TRANSFORMS/flatten_allof.py" "$TEMP_DIR/spec.json" "$TEMP_DIR/spec-flat.json"

echo "[4/5] tfplugingen-openapi → provider_code_spec.json..."
tfplugingen-openapi generate --config "$ROOT/generator_config.yml" --output "$TEMP_DIR/provider_code_spec.json" "$TEMP_DIR/spec-flat.json"

echo "[5/5] Codegen transforms..."
python3 "$TRANSFORMS/escape_go_keywords.py" "$TEMP_DIR/provider_code_spec.json" "$TEMP_DIR/provider_code_spec.san.json"
python3 "$TRANSFORMS/honor_write_only.py" "$TEMP_DIR/spec-flat.json" "$TEMP_DIR/provider_code_spec.san.json" "$TEMP_DIR/provider_code_spec.san.json"
python3 "$TRANSFORMS/fix_descriptions.py" "$TEMP_DIR/provider_code_spec.san.json" "$TEMP_DIR/provider_code_spec.san.json"

echo "[6/6] tfplugingen-framework → Go..."
rm -rf "$ROOT/internal/generated" && mkdir -p "$ROOT/internal/generated"
tfplugingen-framework generate all --input "$TEMP_DIR/provider_code_spec.san.json" --output "$ROOT/internal/generated"

echo "✅ Generated schemas and models in internal/generated/"
