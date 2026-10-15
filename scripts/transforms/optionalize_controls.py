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

# `controls` on security_rule and customization_rule, and the two access_and_data
# containers the server leaves alone.
#
# Measured rather than assumed. A rule created with one entry in each container
# reads back with:
#
#   access          server adds mfaRequired
#   applications    server adds applicationGroups, localDesktop, nonWeb, private
#   tracking        server adds sessionRecording, shouldLogQueryParams,
#                   shouldLogSpaNavigationEvents
#   dataControls    server adds nothing
#   loginControls   server adds nothing
#
# So the first three are genuinely Computed and stay that way -- dropping it there
# fails the apply with "was null, but now cty.False". The last two are not, and are
# included here.
CONTAINERS = ("controls", "data_controls", "login_controls")

# Containers that are themselves Optional+Computed, by the same argument: the
# server returns nothing for them when they are not sent, so the container is no
# more Computed than the controls inside it. Left Computed, the container goes
# unknown even when every control within it is Optional, and access_and_data_rule
# has to pin it to reach an empty plan.
#
# `controls` is absent because it is Required on both security_rule and
# customization_rule, so it never goes unknown to begin with.
OPTIONAL_CONTAINERS = ("data_controls", "login_controls")

# Containers made Optional all the way down, keeping Computed only on the named
# attributes. device_group's posture checks live in `attributes`, and cloud-apps
# (device_group_field_mapping.go) fills in nothing beneath a check except `negate`
# and os_version's `any` flags, both written as .Or(false) and always read back.
DEEP_CONTAINERS = {"attributes": ("negate", "any")}


def attr_kind(attr):
    return next(k for k in attr if k != "name")


def children(attr):
    """The nested attributes of a single_nested attribute, or []."""
    if attr_kind(attr) != "single_nested":
        return []
    return attr[attr_kind(attr)].get("attributes", [])


def nested(attr):
    """The nested attributes of a single or list/set/map nested attribute, or []."""
    body = attr[attr_kind(attr)]
    if not isinstance(body, dict):
        return []
    return body.get("attributes") or body.get("nested_object", {}).get("attributes", [])


def make_optional(attr):
    """Drop computed from an attribute. Reports whether anything changed."""
    body = attr[attr_kind(attr)]
    if not isinstance(body, dict):
        return False
    if body.get("computed_optional_required") != "computed_optional":
        return False
    body["computed_optional_required"] = "optional"
    # A default would be planned into a control the practitioner never wrote,
    # which is the same inconsistency in a different disguise.
    body.pop("default", None)
    return True


def optionalize_deep(attr, keep, path, counter, seen):
    if attr["name"] not in keep and make_optional(attr):
        counter[0] += 1
        seen.add(path)
    for child in nested(attr):
        optionalize_deep(child, keep, f'{path}.{child["name"]}', counter, seen)


def optionalize_controls(schema_attrs, counter, seen):
    for attr in schema_attrs:
        if attr["name"] in DEEP_CONTAINERS:
            optionalize_deep(attr, DEEP_CONTAINERS[attr["name"]], attr["name"], counter, seen)
            continue
        if attr["name"] not in CONTAINERS:
            continue
        if attr["name"] in OPTIONAL_CONTAINERS and make_optional(attr):
            counter[0] += 1
            seen.add(attr["name"])
        for control in children(attr):
            if make_optional(control):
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
