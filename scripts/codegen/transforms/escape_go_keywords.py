#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Rename IR attribute names that are Go reserved keywords by appending '_'
(import -> import_), recursively, at any nesting depth. Keeps attributes as
nested (does NOT convert to object), so per-field optional/validators survive.

Why a trailing '_': convert.snakeToCamel("import_") == "import", so the API wire
key is unchanged and the runtime engine needs no override.

Works around tfplugingen-framework #76/#77 (reserved-keyword crash), whose fix
was applied to the collection-nested branch but not the single_nested branch.
"""
import json
import re
import sys

GO_KEYWORDS = {
    "break", "case", "chan", "const", "continue", "default", "defer", "else",
    "fallthrough", "for", "func", "go", "goto", "if", "import", "interface",
    "map", "package", "range", "return", "select", "struct", "switch", "type",
    "var",
}


def esc(name):
    return name + "_" if name in GO_KEYWORDS else name


def walk_attr(attr):
    """A schema attribute: {name, <kind>: {...}}. Rename + recurse into nesting."""
    attr["name"] = esc(attr["name"])
    kind = next(k for k in attr if k != "name")
    body = attr[kind]
    if kind == "single_nested":
        for a in body.get("attributes", []):
            walk_attr(a)
    elif kind in ("list_nested", "set_nested", "map_nested"):
        for a in body.get("nested_object", {}).get("attributes", []):
            walk_attr(a)
    elif kind == "object":
        for a in body.get("attribute_types", []):
            walk_typedesc(a)
    elif kind in ("list", "set", "map"):
        walk_elem(body.get("element_type", {}))


def walk_typedesc(t):
    """An object attribute_type entry: {name, <typedesc>}."""
    t["name"] = esc(t["name"])
    kind = next(k for k in t if k != "name")
    if kind == "object":
        for a in t["object"].get("attribute_types", []):
            walk_typedesc(a)
    elif kind in ("list", "set", "map"):
        walk_elem(t[kind].get("element_type", {}))


def walk_elem(et):
    if not isinstance(et, dict):
        return
    if "object" in et:
        for a in et["object"].get("attribute_types", []):
            walk_typedesc(a)
    elif "list" in et:
        walk_elem(et["list"].get("element_type", {}))
    elif "set" in et:
        walk_elem(et["set"].get("element_type", {}))
    elif "map" in et:
        walk_elem(et["map"].get("element_type", {}))


# ---------------------------------------------------------------------------
# Pass 2: de-duplicate nested type names within a resource.
#
# tfplugingen-framework names a Go type per nested block by its leaf name only
# (PascalCase), so the same leaf name at two paths -> "XValue redeclared"
# (tfplugingen-framework #152/#156/#216). We make them unique by appending '_'
# to later occurrences. Same trailing-'_' trick: snakeToCamel collapses it, so
# the API wire key is unchanged and convert needs no override.
#
# Only NESTED attributes generate a Go type, so only those need uniquifying.
#
# The suffix is only needed on the *Go type* name, but the generator derives the
# type name and the Terraform attribute name from this one field — so renaming
# here also renames the attribute a practitioner writes in HCL. Left alone that
# produces names like custom_dialog_text_______________. Every rename is
# therefore recorded and undone on the generated Go afterwards by
# restore_attr_names.py, which puts the attribute names back and leaves the type
# names suffixed.
# ---------------------------------------------------------------------------

NESTED_KINDS = {"single_nested", "list_nested", "set_nested", "map_nested"}


# Mirror tfplugingen-framework's FrameworkIdentifier.ToPascalCase exactly:
# regex (^[a-z])|_[a-z0-9] -> upper(strip '_'). Crucially this KEEPS a trailing
# '_' (it isn't followed by a letter), so "rules" -> "Rules" and "rules_" ->
# "Rules_" are DISTINCT — which is what makes the dedup terminate and the
# generated Go type names actually differ.
_snake_letters = re.compile(r"(^[a-z])|_[a-z0-9]")


def pascal(name):
    return _snake_letters.sub(lambda m: m.group(0).replace("_", "").upper(), name)


def uniquify_attr(attr, used, renames):
    kind = next(k for k in attr if k != "name")
    if kind in NESTED_KINDS:
        # base is the name as pass 1 left it, so a keyword escape (import_) is
        # preserved and only the dedup suffix is recorded for removal.
        base = attr["name"]
        while pascal(attr["name"]) in used:
            attr["name"] += "_"
        used.add(pascal(attr["name"]))
        if attr["name"] != base:
            renames[attr["name"]] = base
    # recurse
    body = attr[next(k for k in attr if k != "name")]
    if kind == "single_nested":
        for a in body.get("attributes", []):
            uniquify_attr(a, used, renames)
    elif kind in ("list_nested", "set_nested", "map_nested"):
        for a in body.get("nested_object", {}).get("attributes", []):
            uniquify_attr(a, used, renames)


# ---------------------------------------------------------------------------
# Pass 3: drop RE2-incompatible regex validators.
#
# The generator turns an OAS `pattern` into stringvalidator.RegexMatches(
# regexp.MustCompile(<pattern>)). Go's regexp is RE2, which rejects lookarounds
# and backreferences (ECMA-262 features), so such a validator panics at provider
# init. `pattern` is non-enforced input metadata in the Go SDK, so dropping the
# incompatible ones is safe (TOOL-GAP G1).
# ---------------------------------------------------------------------------

RE2_INCOMPATIBLE = re.compile(r"\(\?[=!<]|\\[1-9]")  # lookarounds / backreferences


def strip_bad_regex(obj):
    if isinstance(obj, dict):
        v = obj.get("validators")
        if isinstance(v, list):
            obj["validators"] = [
                e for e in v
                if not RE2_INCOMPATIBLE.search(
                    (e.get("custom") or {}).get("schema_definition", "") if isinstance(e, dict) else ""
                )
            ]
        for val in obj.values():
            strip_bad_regex(val)
    elif isinstance(obj, list):
        for x in obj:
            strip_bad_regex(x)


ir = json.load(open(sys.argv[1]))
# {"resource_security_rule": {"rules_": "rules", ...}, ...} — keyed by the
# package directory tfplugingen-framework will generate, so the restore pass can
# scope each mapping to the files it came from.
all_renames = {}
for coll, prefix in (("resources", "resource"), ("datasources", "datasource")):
    for r in ir.get(coll, []):
        # Pass 1: escape Go keywords
        for a in r["schema"]["attributes"]:
            walk_attr(a)
        # Pass 2: de-duplicate nested type names (per resource)
        used, renames = set(), {}
        for a in r["schema"]["attributes"]:
            uniquify_attr(a, used, renames)
        if renames:
            all_renames[f"{prefix}_{r['name']}"] = renames
# Pass 3: drop RE2-incompatible regex validators (whole IR)
strip_bad_regex(ir)
json.dump(ir, open(sys.argv[2], "w"))
if len(sys.argv) > 3:
    json.dump(all_renames, open(sys.argv[3], "w"), indent=2, sort_keys=True)
total = sum(len(v) for v in all_renames.values())
print(f"escaped Go keywords + de-duplicated {total} nested type name(s) "
      f"+ dropped RE2-incompatible regex")
