#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Flatten multi-line attribute descriptions into inline markdown so they render
correctly inside the tfplugindocs Schema bullet list.

tfplugindocs' schema renderer emits each attribute as a single tight list item
and writes the description *verbatim* right after "- `name` (Type) " (see
internal/schemamd/write_nested_attribute_type_description.go: it only trims and
writes `" "+desc`, with no indentation or escaping). Because the list is tight
(no blank line between items), ANY block-level break inside a description —
a blank line (`\n\n`) or a markdown list — makes python-markdown (the engine
mkdocs-material uses) either drop the note into a stray top-level paragraph OR
lazily absorb the following sibling bullets into it. Both wreck the rendered
page (verified against the mkdocs build).

The only shape that survives a tight list item is fully-inline content, so we
rewrite descriptions to use inline breaks:
  - paragraph break (blank line)      -> "<br><br>"
  - list item ("* x" / "- x" / "1. x") -> "<br>• x"  (glyph, so markdown can't
                                           re-interpret it as a block list)
  - remaining soft-wrapped newline     -> " "        (let the browser wrap)

This keeps every item tight (siblings intact) while preserving the author's
visible line breaks. Runs on the provider code spec before tfplugingen-framework
(in place), so both Description and MarkdownDescription in the generated Go pick
up the inline form.
"""
import json
import re
import sys

_BULLET = re.compile(r"^[-*+]\s+(.*)$")
_NUMBER = re.compile(r"^(\d+)\.\s+(.*)$")


def fix_description(text):
    """Return an inline-safe single-line rendering of a (possibly multi-line)
    markdown description. Idempotent-ish: input without newlines is only trimmed."""
    text = text.replace("\r\n", "\n").strip()
    if "\n" not in text:
        return text

    parts = []  # (kind, rendered_text); kind in {"blank", "li", "text"}
    for raw in text.split("\n"):
        line = raw.strip()
        if line == "":
            parts.append(("blank", ""))
            continue
        b = _BULLET.match(line)
        n = _NUMBER.match(line)
        if b:
            parts.append(("li", "\u2022 " + b.group(1)))
        elif n:
            parts.append(("li", n.group(1) + ". " + n.group(2)))
        else:
            parts.append(("text", line))

    out = ""
    prev = None
    pending_blank = False
    for kind, rendered in parts:
        if kind == "blank":
            pending_blank = True
            continue
        if out == "":
            sep = ""
        elif pending_blank:
            sep = "<br><br>"
        elif kind == "li" or prev == "li":
            # break before a bullet, and before text that follows a bullet
            sep = "<br>"
        else:
            sep = " "  # join soft-wrapped prose
        out += sep + rendered
        pending_blank = False
        prev = kind
    return out


def _walk(node):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "description" and isinstance(v, str):
                node[k] = fix_description(v)
            else:
                _walk(v)
    elif isinstance(node, list):
        for item in node:
            _walk(item)


def main():
    ir = json.load(open(sys.argv[1]))
    before = json.dumps(ir)
    _walk(ir)
    json.dump(ir, open(sys.argv[2], "w"))
    changed = before != json.dumps(ir)
    print("normalized multi-line descriptions for mkdocs rendering"
          + ("" if changed else " (no changes)"))


if __name__ == "__main__":
    main()
