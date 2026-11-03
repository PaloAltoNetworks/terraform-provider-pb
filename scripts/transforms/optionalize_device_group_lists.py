#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Make every list inside device_group's posture checks plain Optional.

The server never fills a list the practitioner omits, and it never stores an
empty one. Left computed_optional, a list removed from configuration keeps its
prior value, and when nothing else in the plan changes no update is sent at all,
so there is no way to clear it. Plain Optional makes omitting or writing [] mean
"no values", and state.go keeps a configured [] so the apply stays consistent.

Applied to the IR rather than the generated Go so it survives regeneration.

Usage: optionalize_device_group_lists.py <ir-in.json> <ir-out.json>
"""
import json
import sys

RESOURCE = "device_group"
CONTAINER = "attributes"
LISTS = ("list", "list_nested")


def attr_kind(attr):
    return next(k for k in attr if k != "name")


def children(body):
    return body.get("attributes") or (body.get("nested_object") or {}).get("attributes") or []


def walk(attrs, path, changed):
    for attr in attrs:
        kind = attr_kind(attr)
        body = attr[kind]
        here = f'{path}.{attr["name"]}'
        if kind in LISTS and body.get("computed_optional_required") == "computed_optional":
            body["computed_optional_required"] = "optional"
            body.pop("default", None)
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
print(f"forced {len(changed)} device group list(s) to plain Optional")
