#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Make every field inside device_group's posture checks plain Optional, except those with a default.

The server never fills a field the practitioner omits, so Computed is a claim it
does not honour. Left computed_optional, a field removed from configuration keeps
its prior value, and when nothing else in the plan changes no update is sent, so
a list could not be cleared. A field left out of a check that is disabled also
plans unknown, and the server returns nothing to resolve it with. Plain Optional
makes an omitted field null in the plan. A field with a default, such as negate,
stays Optional+Computed because the framework requires Computed for a default.

Run after strip_unreliable_defaults.py, so a default that was stripped is not
left behind as a Computed field, and before soften_conditionally_required.py, so
a field the API requires inside an object is then plainly Required.

Applied to the IR rather than the generated Go so it survives regeneration.

Usage: optionalize_device_group_fields.py <ir-in.json> <ir-out.json>
"""
import json
import sys

RESOURCE = "device_group"
CONTAINER = "attributes"


def attr_kind(attr):
    return next(k for k in attr if k != "name")


def children(body):
    return body.get("attributes") or (body.get("nested_object") or {}).get("attributes") or []


def walk(attrs, path, changed):
    for attr in attrs:
        kind = attr_kind(attr)
        body = attr[kind]
        here = f'{path}.{attr["name"]}'
        if body.get("computed_optional_required") == "computed_optional" and "default" not in body:
            body["computed_optional_required"] = "optional"
            changed.append(here)
        walk(children(body), here, changed)


ir = json.load(open(sys.argv[1]))

changed = []
for entry in ir.get("resources", []):
    if entry["name"] != RESOURCE:
        continue
    for attr in entry["schema"]["attributes"]:
        if attr["name"] == CONTAINER:
            walk(children(attr[attr_kind(attr)]), CONTAINER, changed)

json.dump(ir, open(sys.argv[2], "w"))
print(f"forced {len(changed)} device group field(s) to plain Optional")
