#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Point the rule read schemas at the write shapes so each field has one form.

The API describes some rule fields twice, once for writing and once for reading.
The write form holds plain id arrays; the read form expands the same ids into
{id, name} objects. Same properties, same flags, different element types.

Left alone that asymmetry reaches practitioners: a rule resource would take

    scope = { users = { users = ["0UR..."] } }

while the matching data source would return

    scope = { users = { users = [{ id = "0UR...", name = "Ada" }] } }

so a data source's value could not be fed back into a resource without being
reshaped in HCL. Since composing the two is most of the reason to have a data
source at all, the read schemas are pointed at the write shapes instead.

Two fields are affected:

  scope         GetScope -> PostScope, on all four rule read schemas. The
                access-and-data ones are named AccessAndDataGetScope and
                AccessAndDataPostScope, and wrap the same two.
  applications  AccessAndDataApplications -> AccessAndDataPostApplications, on
                the access-and-data read schema, the only one with the field.

Nothing is lost at runtime: shared.EntityRefs already decodes both forms into a
plain id list, so the expanded response the API actually sends still parses. What
goes is the name, which was never available to the resource either and can be
looked up through prismabrowser_device_group or prismabrowser_user_group.

applications carries one extra wrinkle. Its saas.specific.urls holds objects on
write and bare strings on read, so pointing the read schema at the write shape
would claim a shape the API never sends. flatten_saas_urls.py runs next and
rewrites that property to a plain list of strings, which both directions agree
on; see its docstring for why strict_mode cannot be exposed.

Applied to the spec rather than the generated Go so it survives regeneration, and
scoped to the rule read schemas rather than replacing the read shapes everywhere.
"""
import json
import sys

# (read schema, property, shape it currently points at, write shape to use).
ALIGNMENTS = (
    ("SecurityRuleDetailed", "scope", "GetScope", "PostScope"),
    ("SignInRuleDetailed", "scope", "GetScope", "PostScope"),
    ("CustomizationRuleDetailed", "scope", "GetScope", "PostScope"),
    ("AccessAndDataRuleDetailed", "scope", "AccessAndDataGetScope", "AccessAndDataPostScope"),
    (
        "AccessAndDataRuleDetailed",
        "applications",
        "AccessAndDataApplications",
        "AccessAndDataPostApplications",
    ),
)

spec = json.load(open(sys.argv[1]))
schemas = spec.get("components", {}).get("schemas", {})

missing = sorted({write for *_, write in ALIGNMENTS if write not in schemas})
if missing:
    sys.exit(f"ERROR: write shape(s) missing from the spec, read schemas cannot be aligned: {', '.join(missing)}")

changed = []
for name, prop, current, write in ALIGNMENTS:
    node = schemas.get(name, {}).get("properties", {}).get(prop)
    if node is None:
        # A rule that loses one of these is a spec change worth noticing, not a
        # silent skip: the alignment is what keeps the data sources composable.
        print(f"  WARN: {name} has no {prop} property; skipping")
        continue
    if node.get("$ref", "").endswith("/" + current):
        node["$ref"] = f"#/components/schemas/{write}"
        changed.append(f"{name}.{prop}")
    else:
        # A renamed read schema would otherwise leave the data source with the read shape, silently.
        sys.exit(f"ERROR: {name}.{prop} refers to {node.get('$ref')}, not {current}; update ALIGNMENTS")

json.dump(spec, open(sys.argv[2], "w"))
print(f"aligned {len(changed)} read field(s) with the write shape: {', '.join(changed)}")
