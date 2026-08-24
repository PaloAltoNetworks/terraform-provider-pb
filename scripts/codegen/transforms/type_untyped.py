#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Give every untyped property a concrete type.

A property with no `type`, `$ref`, or composition keyword can't be mapped to a
Terraform attribute, and tfplugingen-openapi drops the whole resource rather than
the single attribute. Two distinct causes, two fixes:

  1. Spec omission -- the property carries an `example` that reveals the intent
     (`position: {example: 1}` is plainly an integer). Infer from the example.

  2. Genuinely polymorphic -- e.g. Chromium policy values, documented as "any JSON
     type (string, boolean, number, object, or array)". Terraform has no such
     type, so model it as a string holding encoded JSON: users write
     `value = jsonencode({...})`. Preferred over DynamicAttribute, which leaks
     unknown-type plan noise into every consumer of the attribute.
"""
import json, copy, sys

spec = json.load(open(sys.argv[1]))

COMPOSED = {'oneOf', 'anyOf', 'allOf', 'properties', 'items', '$ref', 'type'}
JSON_NOTE = ('Supply a JSON-encoded value, e.g. `jsonencode(true)` or '
             '`jsonencode({"key": "value"})`.')

inferred, jsonified = [], []


def example_type(v):
    if isinstance(v, bool):
        return 'boolean'
    if isinstance(v, int):
        return 'integer'
    if isinstance(v, float):
        return 'number'
    if isinstance(v, str):
        return 'string'
    return None


def fix(sub, path):
    if COMPOSED & sub.keys():
        return
    t = example_type(sub.get('example')) if 'example' in sub else None
    if t:
        sub['type'] = t
        inferred.append(f"{path} -> {t}")
        return
    sub['type'] = 'string'
    desc = sub.get('description', '').rstrip()
    sub['description'] = f"{desc} {JSON_NOTE}".strip() if desc else JSON_NOTE
    jsonified.append(path)


def walk_schema(node, path, depth=0):
    if not isinstance(node, dict) or depth > 80:
        return
    for name, sub in (node.get('properties') or {}).items():
        if isinstance(sub, dict):
            fix(sub, f"{path}.{name}")
            walk_schema(sub, f"{path}.{name}", depth + 1)
    if isinstance(node.get('items'), dict):
        walk_schema(node['items'], f"{path}[]", depth + 1)
    if isinstance(node.get('additionalProperties'), dict):
        walk_schema(node['additionalProperties'], f"{path}{{}}", depth + 1)
    for comb in ('oneOf', 'anyOf', 'allOf'):
        for i, x in enumerate(node.get(comb) or []):
            walk_schema(x, f"{path}<{comb}{i}>", depth + 1)


for n, s in (spec.get('components', {}).get('schemas') or {}).items():
    walk_schema(s, n)


def walk(o):
    if isinstance(o, dict):
        for k, v in list(o.items()):
            if k == 'schema' and isinstance(v, dict):
                walk_schema(v, 'inline')
            else:
                walk(v)
    elif isinstance(o, list):
        for x in o:
            walk(x)


walk(spec.get('paths', {}))

json.dump(spec, open(sys.argv[2], 'w'), indent=2)
print(f"typed {len(inferred)} property/ies from example, "
      f"{len(jsonified)} as JSON-encoded string(s)")
for p in inferred + jsonified:
    print("   ", p)
