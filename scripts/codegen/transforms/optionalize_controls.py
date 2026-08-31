#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Make each individual control plain Optional rather than Optional+Computed.

A control the practitioner does not configure is not returned by the API. Verified
against the API: a security rule created with only `webUsbApi` reads back with
exactly `webUsbApi` and nothing else. Computed is a claim that the server may
supply a value the practitioner did not, and for these controls that claim is
false.

The claim is not free. For an Optional+Computed attribute with a null
configuration, the framework marks the plan unknown so the provider can fill it in
(fwserver.MarkComputedNilsAsUnknown). Nothing ever does, so the plan never
settles -- on a minimal access-and-data rule, 19 such attributes marked the
resource as updating, which invalidated 13 computed attributes that did hold
values. That is what access_and_data_rule's resource-level plan pinning exists to
absorb.

Dropping `computed` removes the cause instead:

  - a control absent from configuration plans null and stays null, so it never
    goes unknown and there is nothing to pin;
  - a control removed from configuration plans null and is actually removed,
    where Optional+Computed would have kept the prior value.

Scope is deliberately the *container's direct children* -- the controls
themselves, not their sub-attributes. A field inside a configured control may
genuinely be server-defaulted, and those keep Computed.

Applied to the IR rather than the generated Go so it survives regeneration.

Usage: optionalize_controls.py <ir-in.json> <ir-out.json>
"""
import json
import sys

# Only `controls`, which security_rule and customization_rule use to hold their
# individual controls.
#
# access_and_data's access, applications, tracking, data_controls and login_controls
# look similar but are not the same thing, and were tried here and removed. They are
# scoping structures the server fills in: a rule created without them reads back with
# access.mfaRequired false and every applications category set to accessMode "none".
# Those really are Computed, and dropping it fails the apply with "inconsistent
# result after apply: was null, but now cty.False".
CONTAINERS = ("controls",)


def attr_kind(attr):
    return next(k for k in attr if k != "name")


def children(attr):
    """The nested attributes of a single_nested attribute, or []."""
    if attr_kind(attr) != "single_nested":
        return []
    return attr[attr_kind(attr)].get("attributes", [])


def optionalize_controls(schema_attrs, counter, seen):
    for attr in schema_attrs:
        if attr["name"] not in CONTAINERS:
            continue
        for control in children(attr):
            body = control[attr_kind(control)]
            if not isinstance(body, dict):
                continue
            if body.get("computed_optional_required") != "computed_optional":
                continue
            body["computed_optional_required"] = "optional"
            # A default would be planned into a control the practitioner never
            # wrote, which is the same inconsistency in a different disguise.
            body.pop("default", None)
            counter[0] += 1
            seen.add(f'{attr["name"]}.{control["name"]}')


ir = json.load(open(sys.argv[1]))

counter = [0]
seen = set()
for coll in ("resources", "datasources"):
    for entry in ir.get(coll, []):
        optionalize_controls(entry["schema"]["attributes"], counter, seen)

json.dump(ir, open(sys.argv[2], "w"))
print(f"forced {counter[0]} control(s) to plain Optional across "
      f"{len({s.split('.')[0] for s in seen})} container(s)")
