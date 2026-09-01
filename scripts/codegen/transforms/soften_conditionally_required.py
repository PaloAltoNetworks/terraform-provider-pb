#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Soften attributes that are only required because their parent exists.

OpenAPI `required` means "required if this object is present". Terraform's
Required means "the practitioner must always write this". tfplugingen-openapi
maps one to the other directly, and for a property inside an optional object that
mapping is wrong: the object may be absent entirely, in which case its required
property is not something the practitioner has to supply at all.

Left alone it stops the resource ever producing an empty plan, through a route
that is not obvious. Terraform decides what to propose per attribute in
objchange.proposedNewAttributes, and for an Optional+Computed attribute whose
configuration is null it normally reuses the prior state -- except for this
exception, in github.com/hashicorp/terraform@v1.14.5/internal/plans/objchange/objchange.go, optionalValueNotComputable:

    If the prior value has any non-null attributes which are not computed in
    the schema, then we know there was previously a configuration value which
    set those.

The walk only asks whether each attribute is Computed. A Required one is not, so
a server-populated object containing one looks like an object the practitioner
wrote and has now deleted. Terraform proposes null, that differs from prior, and
the difference is what triggers the framework's MarkComputedNilsAsUnknown pass --
which marks every Computed-with-null-config attribute across the whole resource
as unknown.

access_and_data_rule showed this plainly. A rule that configures only the saas
category reads back with the other four filled in by the server, each carrying
accessMode "none", and the plan came out:

  ~ application_groups = {
      ~ access_mode = "none" -> (known after apply)

with nineteen unrelated attributes dragged unknown behind it. It had been papered
over with a resource-level plan modifier pinning most of the rule.

So: any attribute that is `required` and sits anywhere beneath a
`computed_optional` attribute becomes `computed_optional` itself. Required is only
kept where the practitioner really must always supply the value -- top level, or
inside a parent that is itself required.

What is lost: configuring the parent but omitting the property no longer fails at
plan time with "Missing required argument". It reaches the API and returns a
validation error instead. That is a worse message for an unusual configuration,
and it is worth it.

Usage: soften_conditionally_required.py <ir-in.json> <ir-out.json>
"""
import json
import sys

NESTED_KINDS = ("list_nested", "set_nested", "map_nested")


def attr_kind(attr):
    return next(k for k in attr if k != "name")


def nested_attributes(attr):
    kind = attr_kind(attr)
    body = attr[kind]
    if not isinstance(body, dict):
        return []
    if kind == "single_nested":
        return body.get("attributes", [])
    if kind in NESTED_KINDS:
        return body.get("nested_object", {}).get("attributes", [])
    return []


def soften(attrs, under_computed_optional, path, counter, seen):
    for attr in attrs:
        body = attr[attr_kind(attr)]
        optionality = body.get("computed_optional_required") if isinstance(body, dict) else None
        here = path + [attr["name"]]

        if under_computed_optional and optionality == "required":
            body["computed_optional_required"] = "computed_optional"
            counter[0] += 1
            seen.add(".".join(here))
            optionality = "computed_optional"

        soften(
            nested_attributes(attr),
            under_computed_optional or optionality == "computed_optional",
            here,
            counter,
            seen,
        )


ir = json.load(open(sys.argv[1]))

counter = [0]
seen = set()
for coll in ("resources", "datasources"):
    for entry in ir.get(coll, []):
        soften(entry["schema"]["attributes"], False, [entry["name"]], counter, seen)

json.dump(ir, open(sys.argv[2], "w"))
print(f"softened {counter[0]} conditionally-required attribute(s) to computed_optional")
for p in sorted(seen)[:12]:
    print(f"    {p}")
if len(seen) > 12:
    print(f"    … and {len(seen) - 12} more distinct path(s)")
