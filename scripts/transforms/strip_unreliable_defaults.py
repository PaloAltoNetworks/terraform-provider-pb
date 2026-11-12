#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Drop `default` from attributes the API does not actually default.

A spec `default` becomes a Terraform `Default`, which puts the value in the plan
whenever the practitioner omits the attribute. That is only safe if the API
returns the same value — otherwise the apply ends with "Provider produced
inconsistent result after apply", on a configuration that never mentioned the
attribute.

Each entry below was measured against the API, not inferred. Removing the
default leaves the attribute computed_optional, so a value the server does
return is still accepted; nothing is planned when it does not.

Applied to the IR rather than the generated Go so it survives regeneration.

Usage: strip_unreliable_defaults.py <ir-in.json> <ir-out.json>
"""
import json
import sys

# resource -> dotted attribute path -> why
UNRELIABLE = {
    "security_rule": {
        # Returned only when action=allowSpecific. Under action=allowAny the
        # handler discards the whole control and ToDTO emits just the action, so
        # the planned `true` has nothing to match. Sending it explicitly under
        # allowAny is accepted and silently dropped, which ValidateConfig
        # rejects separately.
        "controls.allowed_printers.allow_save_as_pdf":
            "returned only under action=allowSpecific",
    },
}

# Resources planned from the server's dry run. The dry run supplies every value
# the server fills in, so no static default is ever right: one would put a value
# in the plan before the server is asked, and on a configuration that still holds
# unknown values, Terraform's second plan during apply would then contradict it.
# Every default in these resources is dropped.
RESOLVED_BY_DRY_RUN = {"access_and_data_rule"}

KINDS = ("bool", "string", "int64", "float64", "number", "list", "set", "map",
         "single_nested", "list_nested", "set_nested", "object")


def kind_of(attr):
    return next((k for k in KINDS if k in attr), None)


def children(body):
    return body.get("attributes") or (body.get("nested_object") or {}).get("attributes")


def find(attrs, parts):
    """Walk a dotted path through the IR, returning the attribute body."""
    head, rest = parts[0], parts[1:]
    for attr in attrs or []:
        if attr.get("name") != head:
            continue
        kind = kind_of(attr)
        if kind is None:
            return None
        body = attr[kind]
        return body if not rest else find(children(body), rest)
    return None


def strip_all(attrs):
    """Drop `default` from every attribute under attrs, at any depth."""
    count = 0
    for attr in attrs or []:
        kind = kind_of(attr)
        if kind is None:
            continue
        body = attr[kind]
        if body.pop("default", None) is not None:
            count += 1
        count += strip_all(children(body))
    return count


def main(src, dst):
    ir = json.load(open(src))
    by_name = {r["name"]: r for r in ir.get("resources", [])}
    stripped = 0
    missing = []

    for resource, paths in UNRELIABLE.items():
        res = by_name.get(resource)
        if res is None:
            missing.append(resource)
            continue
        for path in paths:
            body = find(res["schema"]["attributes"], path.split("."))
            if body is None:
                missing.append(f"{resource}.{path}")
                continue
            if body.pop("default", None) is not None:
                stripped += 1

    for resource in sorted(RESOLVED_BY_DRY_RUN):
        res = by_name.get(resource)
        if res is None:
            missing.append(resource)
            continue
        stripped += strip_all(res["schema"]["attributes"])

    # A path that no longer resolves means the schema moved and the entry is
    # silently doing nothing. Fail rather than regenerate a plan that breaks.
    if missing:
        sys.exit("strip_unreliable_defaults: no such attribute: " + ", ".join(missing))

    json.dump(ir, open(dst, "w"), indent=2)
    print(f"stripped {stripped} unreliable default(s)")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
