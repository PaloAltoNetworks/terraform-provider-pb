#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Honor OpenAPI `writeOnly` in the provider code spec (the IR).

tfplugingen-openapi drops the spec's `writeOnly` flag, so a write-only property is
emitted like any other non-required field: computed_optional, often carrying a
`default`. That is wrong for a write-only field — the API accepts it on write but
never returns it on read, so a Computed/Default value can't be reconciled with the
(absent) read-back. The moment the block is configured, Terraform fails with
"Provider produced inconsistent result after apply" (e.g. access_and_data_rule's
`data_controls.bypass_dlp_profile_validation`, whose spec `default: false` was
injected into the plan even when the user omitted it, then came back null).

Fix: for every attribute that is `writeOnly` in the spec, force a plain **Optional**
(drop `computed` and any `default`). The provider then never plans a value the API
won't echo; an omitted write-only field stays null on both sides.

Resources only: a data source reads, so its write-only attributes stay as generated, Computed.

`writeOnly` survives only in the OpenAPI spec (not the IR), so we read the flag from
the spec and match IR attributes by *normalized* name (lowercased, non-alphanumerics
stripped) — robust to the camelCase→snake_case rename the generator applies.

Usage: honor_write_only.py <spec-flat.json> <ir-in.json> <ir-out.json>
"""
import json
import re
import sys

NESTED_KINDS = ("list_nested", "set_nested", "map_nested")


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def write_only_names(node, out):
    """Collect normalized names of every property flagged writeOnly in the spec."""
    if isinstance(node, dict):
        props = node.get("properties")
        if isinstance(props, dict):
            for k, v in props.items():
                if isinstance(v, dict) and v.get("writeOnly") is True:
                    out.add(norm(k))
        for v in node.values():
            write_only_names(v, out)
    elif isinstance(node, list):
        for v in node:
            write_only_names(v, out)


def optionalize(attr, wo, counter):
    """Force a writeOnly attribute to plain Optional, then recurse into nesting."""
    kind = next(k for k in attr if k != "name")
    body = attr[kind]
    if isinstance(body, dict) and norm(attr["name"]) in wo:
        if body.get("computed_optional_required") != "optional" or "default" in body:
            body["computed_optional_required"] = "optional"
            body.pop("default", None)
            counter[0] += 1
    if kind == "single_nested":
        for a in body.get("attributes", []):
            optionalize(a, wo, counter)
    elif kind in NESTED_KINDS:
        for a in body.get("nested_object", {}).get("attributes", []):
            optionalize(a, wo, counter)


spec = json.load(open(sys.argv[1]))
ir = json.load(open(sys.argv[2]))

wo = set()
write_only_names(spec, wo)

counter = [0]
for r in ir.get("resources", []):
    for a in r["schema"]["attributes"]:
        optionalize(a, wo, counter)

json.dump(ir, open(sys.argv[3], "w"))
print(f"honored writeOnly: forced {counter[0]} attribute(s) to plain Optional "
      f"(writeOnly names: {sorted(wo)})")
