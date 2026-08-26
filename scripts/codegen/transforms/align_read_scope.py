#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Point the rule read schemas at PostScope so scope has one shape in Terraform.

The API describes scope twice. PostScope, used by rule POST/PUT, holds plain id
arrays. GetScope, used by the four *RuleDetailed read schemas, expands the same
ids into {id, name} objects. Same five dimensions, same isAny flags, different
element types on deviceGroups, locations, users and userGroups.

Left alone that asymmetry reaches practitioners: a rule resource would take

    scope = { users = { users = ["0UR..."] } }

while the matching data source would return

    scope = { users = { users = [{ id = "0UR...", name = "Ada" }] } }

so a data source's scope could not be fed back into a resource without being
reshaped in HCL. Since composing the two is most of the reason to have a data
source at all, the read schemas are pointed at PostScope instead.

Nothing is lost at runtime: shared.EntityRefs already decodes both forms into a
plain id list, so the expanded response the API actually sends still parses. What
goes is the name, which was never available to the resource either and can be
looked up through pb_device_group or pb_user_group.

Applied to the spec rather than the generated Go so it survives regeneration, and
scoped to the four rule read schemas rather than replacing GetScope everywhere.
"""
import json
import sys

TARGETS = (
    "SecurityRuleDetailed",
    "SignInRuleDetailed",
    "CustomizationRuleDetailed",
    "AccessAndDataRuleDetailed",
)

spec = json.load(open(sys.argv[1]))
schemas = spec.get("components", {}).get("schemas", {})

if "PostScope" not in schemas:
    sys.exit("ERROR: PostScope is missing from the spec; the read schemas cannot be aligned")

changed = []
for name in TARGETS:
    scope = schemas.get(name, {}).get("properties", {}).get("scope")
    if scope is None:
        # A rule type without a scope is a spec change worth noticing, not a
        # silent skip: the alignment below is what keeps the data sources usable.
        print(f"  WARN: {name} has no scope property; skipping")
        continue
    if scope.get("$ref", "").endswith("/GetScope"):
        scope["$ref"] = "#/components/schemas/PostScope"
        changed.append(name)

json.dump(spec, open(sys.argv[2], "w"))
print(f"aligned read scope to PostScope in {len(changed)} rule schema(s): {', '.join(changed)}")
