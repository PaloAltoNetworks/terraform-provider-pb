#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Undo the '_' suffixes on generated Terraform attribute names.

escape_go_keywords.py appends '_' to an IR attribute name for two reasons: to
dodge a Go reserved word (type -> type_), and so tfplugingen-framework emits a
unique Go type for a nested attribute. The generator derives both
the Go type name and the Terraform attribute name from that one field, so the
suffix leaks into the schema a practitioner writes against:

    type_ = "Rule"
    custom_dialog_text_______________ = "..."     # 15 underscores
    running_processes = { win_ = [...], mac_os__ = [...] }

Only the generated Go identifier needs either suffix. This pass reads the
rename map and rewrites the attribute names back in the generated Go —
schema keys, tfsdk tags, AttributeTypes keys and the paths in generated
diagnostics — while leaving Win_Value, MacOs__Value and friends alone.

Every occurrence is a quoted string, and Go type names are never quoted, which
is what makes the two safely separable with a literal substitution.

Usage: restore_attr_names.py <renames.json> <generated-dir>
"""
import json
import pathlib
import re
import sys

renames_path, generated_dir = sys.argv[1], pathlib.Path(sys.argv[2])
all_renames = json.load(open(renames_path))

total_files = 0
total_subs = 0

for package, renames in sorted(all_renames.items()):
    pkg_dir = generated_dir / package
    if not pkg_dir.is_dir():
        print(f"  WARN: no generated package {package}; skipping {len(renames)} rename(s)")
        continue

    # Longest first so "x__" is never matched by the rule for "x_". The closing
    # quote already prevents that, but ordering makes it true independent of it.
    ordered = sorted(renames.items(), key=lambda kv: -len(kv[0]))

    for go_file in sorted(pkg_dir.glob("*.go")):
        src = go_file.read_text()
        out = src
        for suffixed, original in ordered:
            # Two quoted forms appear in generated code: a bare "name" (schema
            # keys, AttributeTypes keys, error paths) and the struct tag
            # tfsdk:"name". Both are safe to rewrite; type names are unquoted.
            out = out.replace(f'"{suffixed}"', f'"{original}"')
        if out != src:
            n = sum(src.count(f'"{s}"') for s, _ in ordered)
            go_file.write_text(out)
            total_files += 1
            total_subs += n

    # A rename is only safe if it does not collide with a real sibling. Two
    # attributes under one parent cannot share a name in the source spec, so a
    # collision here means the assumption broke and the schema would be wrong.
    for go_file in sorted(pkg_dir.glob("*.go")):
        text = go_file.read_text()
        for match in re.finditer(r"Attributes: map\[string\]schema\.Attribute\{", text):
            depth, keys, i = 0, [], match.end()
            while i < len(text):
                ch = text[i]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0:
                    key = re.match(r'"([a-z0-9_]+)": schema\.', text[i:])
                    if key:
                        keys.append(key.group(1))
                i += 1
            dupes = {k for k in keys if keys.count(k) > 1}
            if dupes:
                sys.exit(f"ERROR: restoring names collided in {go_file.name}: {sorted(dupes)}")

print(f"restored {total_subs} dedup-suffixed attribute name(s) across {total_files} file(s)")
