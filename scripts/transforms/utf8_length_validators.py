#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Count string lengths in characters, as the API does, rather than in bytes.

tfplugingen-openapi turns a spec minLength/maxLength into
stringvalidator.LengthAtLeast / LengthAtMost / LengthBetween, which measure
len(value): bytes. The API validates the same limits in characters (ogen counts
[]rune). A name in Hebrew, CJK or accented Latin takes 2-3 bytes a character, so
a value the API accepted, for example a 300-character rule name of "é" (600
bytes), failed the provider's validator and broke import with
`terraform plan -generate-config-out`.

The UTF8Length* validators in the same package count runes, which matches the API.

Applied to the IR rather than the generated Go so it survives regeneration.

Usage: utf8_length_validators.py <ir-in.json> <ir-out.json>
"""
import json
import sys

RENAMES = {
    "stringvalidator.LengthAtLeast(": "stringvalidator.UTF8LengthAtLeast(",
    "stringvalidator.LengthAtMost(": "stringvalidator.UTF8LengthAtMost(",
    "stringvalidator.LengthBetween(": "stringvalidator.UTF8LengthBetween(",
}


def _walk(node, counter):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "schema_definition" and isinstance(v, str):
                for old, new in RENAMES.items():
                    if v.startswith(old):
                        node[k] = new + v[len(old):]
                        counter[0] += 1
            else:
                _walk(v, counter)
    elif isinstance(node, list):
        for item in node:
            _walk(item, counter)


def _leftovers(node, found):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "schema_definition" and isinstance(v, str):
                if "stringvalidator.Length" in v:
                    found.append(v)
            else:
                _leftovers(v, found)
    elif isinstance(node, list):
        for item in node:
            _leftovers(item, found)


def main():
    ir = json.load(open(sys.argv[1]))
    counter = [0]
    _walk(ir, counter)

    # Fail loudly: if the generator changes how it writes these validators, the
    # renames stop matching and the byte-counting ones would come back silently.
    found = []
    _leftovers(ir, found)
    if counter[0] == 0 or found:
        print(f"switched {counter[0]} validators; byte-counting ones left: {len(found)}", file=sys.stderr)
        for v in found[:10]:
            print(f"  {v}", file=sys.stderr)
        sys.exit(1)

    json.dump(ir, open(sys.argv[2], "w"))
    print(f"switched {counter[0]} string length validators to count characters")


if __name__ == "__main__":
    main()
