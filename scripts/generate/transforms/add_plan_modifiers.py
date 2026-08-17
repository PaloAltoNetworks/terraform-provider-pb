#!/usr/bin/env python3
"""Add UseStateForUnknown() to top-level computed *scalar* attributes.

tfplugingen-framework emits no plan modifiers, so a Computed attribute not set in
config is planned as "(known after apply)" on every update — even when unchanged.
UseStateForUnknown keeps the prior state value, so unchanged computed fields stay
stable in the plan.

Approach (deny-list, top-level only):
  - Most computed/computed_optional fields are NOT really server-computed — they
    are user config that may carry a default. Those should reuse prior state on
    update, so they get UseStateForUnknown.
  - A small set IS genuinely server-volatile (timestamps, configuration version,
    the `metadata` block, server-assigned priority/status). They change on their
    own, so UseStateForUnknown would freeze a stale value and cause "provider
    produced inconsistent result after apply". Those are left alone.

Hard constraints:
  - SCALARS only. objectplanmodifier.UseStateForUnknown() on a nested object
    crashes the generated strict ValueFromObject on create ("X is missing from
    object"), so top-level objects/lists are never touched (e.g. `scope`).
  - TOP-LEVEL only — nested attributes are deliberately untouched (a nested
    computed scalar lives inside an object that is itself unknown on update, so
    stabilising it has no effect).

Runs on the provider code spec before tfplugingen-framework.
"""
import json
import sys

# kind -> (planmodifier package, import path)
PLANMODIFIER = {
    "bool":          ("boolplanmodifier",    "github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"),
    "string":        ("stringplanmodifier",  "github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"),
    "int64":         ("int64planmodifier",   "github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"),
    "float64":       ("float64planmodifier", "github.com/hashicorp/terraform-plugin-framework/resource/schema/float64planmodifier"),
    "number":        ("numberplanmodifier",  "github.com/hashicorp/terraform-plugin-framework/resource/schema/numberplanmodifier"),
    # NOTE: single_nested is intentionally NOT here. objectplanmodifier.UseStateForUnknown()
    # on a top-level computed object crashes `create` — the framework reconstructs the
    # (unknown-on-create) object through the generated strict ValueFromObject, which rejects
    # the partial result ("X is missing from object"). Verified three ways; nested handling
    # is irrelevant. Top-level objects therefore stay "(known after apply)" on update.
}

COMPUTED_OPTIONAL_REQUIRED_KEY = "computed_optional_required"

# Genuinely server-volatile top-level fields: they change on their own (every
# update, or server-side), so they must stay unknown. Everything else top-level
# is treated as stable and gets UseStateForUnknown. (`metadata` is also an object
# and would be skipped anyway, but it's listed to document intent.)
COMPUTED_ATTRIBUTES = {
    "metadata",               # rules: server-owned block (created/updated/version)
    "configuration_version",  # bumps on every change
    "updated_at",             # changes every update (device_group)
    "updated_by",             # changes every update
    "last_updated",           # changes every update (user_group)
    "priority",               # server-assigned; changes on reposition
    "status",                 # server-reported state (cloud_storage)
}


def kind_of(attr):
    return next(k for k in attr if k != "name")


def use_state_for_unknown(kind):
    pkg, imp = PLANMODIFIER[kind]
    return {
        "custom": {
            "imports": [{"path": imp}],
            "schema_definition": f"{pkg}.UseStateForUnknown()",
        }
    }


ir = json.load(open(sys.argv[1]))
n = 0
# Resources only — data sources are read-only (no plan/update).
for r in ir.get("resources", []):
    for a in r["schema"]["attributes"]:          # TOP-LEVEL only — no recursion
        if a.get("name") in COMPUTED_ATTRIBUTES:
            continue
        kind = kind_of(a)
        if kind not in PLANMODIFIER:                  # scalars only (objects/lists crash or are moot)
            continue
        body = a[kind]
        if body.get(COMPUTED_OPTIONAL_REQUIRED_KEY) in ("computed", "computed_optional") and "plan_modifiers" not in body:
            body["plan_modifiers"] = [use_state_for_unknown(kind)]
            n += 1
json.dump(ir, open(sys.argv[2], "w"))
print(f"added UseStateForUnknown to {n} top-level computed scalars (denylist: {sorted(COMPUTED_ATTRIBUTES)})")
