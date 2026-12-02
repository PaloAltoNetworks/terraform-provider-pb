#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Mark the shared id/address arrays as Terraform sets.

These schemas hold identifiers — pulids, IP addresses, country codes, URL category names. Order
carries no meaning and every one is already `uniqueItems: true`, so nothing a
practitioner can write distinguishes two orderings. The server treats them the
same way and sorts what it returns: scope.locations sent as
["ZW","US","AF","MX","BR"] reads back as ["AF","BR","MX","US","ZW"].

A Terraform list is ordered, so that reordering is a different value. It fails
the apply with "inconsistent result after apply", and on a plain refresh it is
a diff that never converges. A set has no order, so it is not a change at all,
and the framework rejects a duplicate element for free.

`format: set` is read by tfplugingen-openapi and switches the attribute from
ListAttribute to SetAttribute. Its DESIGN.md calls `set` "a custom format that
only this generator tool is expected to support"; OpenAPI treats `format` as an
open string, so other tooling ignores it rather than failing.

Runs before flatten_allof so that marking each schema once covers every $ref to
it. flatten_allof carries `format` into the parent, being neither structural
nor inline-only.

Usage: unordered_arrays_as_sets.py <spec-in.json> <spec-out.json>
"""
import json
import sys

# schema -> why it is unordered
UNORDERED = {
    "PulidArray": "a collection of unique pulids; order carries no meaning",
    "PulidArrayLarge": "a collection of unique pulids; order carries no meaning",
    "IPArray": "a collection of unique IP addresses or CIDRs",
    "CountryCodeArray": "a collection of unique country codes",
    "WebClassificationInputs": "a collection of unique URL categories; the server reads them back in storage order",
}


def main(src, dst):
    spec = json.load(open(src))
    schemas = spec.get("components", {}).get("schemas", {})
    marked, problems = [], []

    for name in UNORDERED:
        schema = schemas.get(name)
        if schema is None:
            problems.append(f"{name}: no such schema")
            continue
        if schema.get("type") != "array":
            problems.append(f"{name}: not an array")
            continue
        # Without uniqueItems the spec permits a repeat, which a set cannot
        # hold. Marking it anyway would silently drop one.
        if not schema.get("uniqueItems"):
            problems.append(f"{name}: not uniqueItems, so a set would drop a repeat")
            continue
        schema["format"] = "set"
        marked.append(name)

    # A schema that moved or lost uniqueItems means the entry is silently doing
    # nothing and the attribute is quietly an ordered list again.
    if problems:
        sys.exit("unordered_arrays_as_sets: " + "; ".join(problems))

    json.dump(spec, open(dst, "w"), indent=2)
    print(f"marked {len(marked)} shared array schema(s) as sets: {', '.join(marked)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
