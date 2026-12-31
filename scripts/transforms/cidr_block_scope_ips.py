#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Give the rule scope IP sets the customtypes.CidrBlock element type.

The API normalizes a bare address to its single-host block: a rule created with
public_ips = ["1.1.1.1"] reads back with ["1.1.1.1/32"]. State is written from
the GET, so the planned element no longer matches and the apply fails with
"planned set element ... does not correlate with any element in actual".

CidrBlock's StringSemanticEquals treats "1.1.1.1" and "1.1.1.1/32" as equal, so
the framework keeps the configured form in state after create, update and read.

Resources only: semantic equality has no prior value to keep in a data source.

Usage: cidr_block_scope_ips.py <ir-in.json> <ir-out.json>
"""
import json
import sys

# scope.<dimension>.<dimension> on every rule resource.
DIMENSIONS = ("public_ips", "private_ips")

CUSTOM_TYPE = {
    "import": {"path": "github.com/PaloAltoNetworks/terraform-provider-pb/internal/customtypes"},
    "type": "customtypes.CidrBlockType{}",
    "value_type": "customtypes.CidrBlockValue",
}


def find(attrs, name):
    return next((a for a in attrs if a["name"] == name), None)


ir = json.load(open(sys.argv[1]))

changed = []
for resource in ir.get("resources", []):
    scope = find(resource["schema"]["attributes"], "scope")
    if scope is None or "single_nested" not in scope:
        continue
    for dimension in DIMENSIONS:
        container = find(scope["single_nested"].get("attributes", []), dimension)
        if container is None or "single_nested" not in container:
            continue
        members = find(container["single_nested"].get("attributes", []), dimension)
        if members is None or "set" not in members:
            continue
        members["set"]["element_type"] = {"string": {"custom_type": CUSTOM_TYPE}}
        changed.append(f'{resource["name"]}.scope.{dimension}.{dimension}')

json.dump(ir, open(sys.argv[2], "w"))
print(f"set the CidrBlock element type on {len(changed)} scope IP set(s)")
