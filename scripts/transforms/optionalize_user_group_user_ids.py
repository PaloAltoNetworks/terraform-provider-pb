#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Make a user group's userIds optional, and a set of unique pulids.

The spec marks POST /v1/user-groups userIds as required, but the API creates a
group without it, and a group whose members are managed elsewhere (directory
sync, the dashboard) has no reason to name them in Terraform.

The ids are unique and the server does not keep their order, so the property
points at PulidArray, which unordered_arrays_as_sets.py turns into a set.

Usage: optionalize_user_group_user_ids.py <spec-in.json> <spec-out.json>
"""
import json
import sys


def main(src, dst):
    with open(src) as f:
        spec = json.load(f)

    schema = spec["paths"]["/v1/user-groups"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    if "userIds" not in schema.get("required", []):
        sys.exit("ERROR: POST /v1/user-groups no longer requires userIds, so this transform has nothing to do; delete it and its step in scripts/generate.sh")
    schema["properties"]["userIds"] = {
        "allOf": [
            {"$ref": "#/components/schemas/PulidArray"},
            {"description": "List of user IDs"},
        ]
    }
    schema["required"] = [name for name in schema.get("required", []) if name != "userIds"]

    with open(dst, "w") as f:
        json.dump(spec, f, indent=2)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
