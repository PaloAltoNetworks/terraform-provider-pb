#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Make a group's member id array an optional Terraform set.

A group's members are a set of unique ids. The create body marks `userIds`
required, but the API accepts an empty array, so a practitioner can leave the
attribute out and get an empty group: omitting it and writing `[]` mean the
same thing. Terraform's Required would force them to write `user_ids = []`.

The set kind is here and not in unordered_arrays_as_sets.py because the schema
is an inline property of the create body, not a shared component, so there is no
single schema to mark.

Every entry fails loudly if the attribute is missing or is neither a list nor a set, so a
spec change cannot quietly turn this step into a no-op.

Usage: optional_member_sets.py <ir-in.json> <ir-out.json>
"""
import json
import sys

MEMBER_DESCRIPTION = "IDs of the users in the group. Omit for an empty group. A group that has members cannot be emptied."

# resource -> attributes that are members of the group
MEMBER_ATTRS = {
    "user_group": ["user_ids"],
}


def main(src, dst):
    ir = json.load(open(src))
    resources = {r["name"]: r for r in ir.get("resources", [])}
    changed, problems = [], []

    for res_name, attr_names in MEMBER_ATTRS.items():
        resource = resources.get(res_name)
        if resource is None:
            problems.append(f"{res_name}: no such resource")
            continue
        attrs = {a["name"]: a for a in resource["schema"]["attributes"]}
        for attr_name in attr_names:
            attr = attrs.get(attr_name)
            if attr is None or not ({"list", "set"} & attr.keys()):
                problems.append(f"{res_name}.{attr_name}: not a list or set attribute")
                continue
            body = attr.pop("list", None) or attr.pop("set")
            body["computed_optional_required"] = "optional"
            body["description"] = MEMBER_DESCRIPTION
            attr["set"] = body
            changed.append(f"{res_name}.{attr_name}")

    if problems:
        sys.exit("optional_member_sets: " + "; ".join(problems))

    json.dump(ir, open(dst, "w"))
    print(f"made {len(changed)} member attribute(s) optional sets: {', '.join(changed)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
