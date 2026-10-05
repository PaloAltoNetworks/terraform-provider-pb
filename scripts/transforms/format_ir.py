#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Pretty-print the provider code spec so its diff is reviewable.

provider_code_spec.json is committed, and this script's banner asks the next
reviewer to read its diff alongside internal/generated. The IR steps before
this one write compact JSON, which puts the whole 2 MB spec on a single line:
every regeneration then shows as one changed line, and a review cannot tell a
renamed attribute from a re-typed one.

Runs last among the IR steps so it formats whatever they leave behind, and
before tfplugingen-framework so the generator reads the same bytes that get
committed. Formatting carries no meaning to the generator.

indent=2 and nothing else -- no key sorting, which would reorder the file
without changing it and bury the real diff a second time.
"""
import json
import sys

ir = json.load(open(sys.argv[1]))

with open(sys.argv[2], "w") as out:
    json.dump(ir, out, indent=2)
    out.write("\n")

print("formatted the IR with indent=2")
