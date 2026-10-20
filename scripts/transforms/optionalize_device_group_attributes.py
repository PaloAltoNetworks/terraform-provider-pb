#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Make device_group's `attributes` and each posture check in it plain Optional.

The same argument as optionalize_controls.py, applied to device groups: a check
the practitioner does not configure is not returned by the API, so Computed is a
claim the server never honours. Left computed_optional, every unconfigured check
plans unknown, and a check removed from configuration keeps its prior value
instead of being disabled.

Scope is the container and its direct children: the checks themselves, such as
`screen_lock` or `firewall`, not their fields. A field inside a configured check
keeps whatever the generator gave it, so a server default added later is still
accepted.

Applied to the IR rather than the generated Go so it survives regeneration.

Usage: optionalize_device_group_attributes.py <ir-in.json> <ir-out.json>
"""
import json
import sys

RESOURCE = "device_group"
CONTAINER = "attributes"


def attr_kind(attr):
    return next(k for k in attr if k != "name")


def make_optional(attr):
    """Drop computed from an attribute. Reports whether anything changed."""
    body = attr[attr_kind(attr)]
    if not isinstance(body, dict):
        return False
    if body.get("computed_optional_required") != "computed_optional":
        return False
    body["computed_optional_required"] = "optional"
    # A default would be planned into a check the practitioner never wrote.
    body.pop("default", None)
    return True


ir = json.load(open(sys.argv[1]))

changed = []
for entry in ir.get("resources", []):
    if entry["name"] != RESOURCE:
        continue
    for attr in entry["schema"]["attributes"]:
        if attr["name"] != CONTAINER:
            continue
        if make_optional(attr):
            changed.append(CONTAINER)
        for check in attr[attr_kind(attr)].get("attributes", []):
            if make_optional(check):
                changed.append(f'{CONTAINER}.{check["name"]}')

json.dump(ir, open(sys.argv[2], "w"))
print(f"forced {len(changed)} device group attribute(s) to plain Optional")
