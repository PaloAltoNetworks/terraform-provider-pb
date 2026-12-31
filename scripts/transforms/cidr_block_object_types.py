#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Carry the CidrBlock element type into the generated scope IP object types.

cidr_block_scope_ips.py sets the custom element type in the IR, and
tfplugingen-framework puts it on the schema attribute. But the generator ignores
a custom element type when it writes the parent object's methods:
PublicIpsValue.AttributeTypes and ToObjectValue still declare the set as
types.StringType. The two disagree, and an apply fails with "Invalid Object
Attribute Type" (measured on pb_sign_in_rule with this pass skipped).

This pass replaces types.StringType with customtypes.CidrBlockType{} inside the
methods of PublicIpsValue and PrivateIpsValue, in every generated file that
already imports customtypes.

Usage: cidr_block_object_types.py <generated-dir>
"""
import pathlib
import re
import sys

RECEIVERS = ("PublicIpsValue", "PrivateIpsValue")

generated_dir = pathlib.Path(sys.argv[1])

# A top-level func runs from its "func " line to the next top-level declaration.
func_re = re.compile(r"^func \(v (\w+)\) .*?(?=^func |^type |^var |\Z)", re.S | re.M)

total_files = 0
total_subs = 0
for path in sorted(generated_dir.glob("*/*.go")):
    src = path.read_text()
    if "internal/customtypes" not in src:
        continue

    subs = 0

    def fix(match):
        global subs
        if match.group(1) not in RECEIVERS:
            return match.group(0)
        body, n = re.subn(r"\btypes\.StringType\b", "customtypes.CidrBlockType{}", match.group(0))
        subs += n
        return body

    out = func_re.sub(fix, src)
    if subs == 0:
        sys.exit(f"error: {path} imports customtypes but no {' or '.join(RECEIVERS)} method used types.StringType")
    path.write_text(out)
    total_files += 1
    total_subs += subs

print(f"set the CidrBlock element type in {total_subs} place(s) across {total_files} file(s)")
