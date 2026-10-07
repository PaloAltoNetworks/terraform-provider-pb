#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Type-aware allOf flattener: codegen-prep transform so OAS3 schema composition
(allOf) is collapsed into plain object/scalar schemas that tfplugingen-openapi
(and other codegen tools that don't support allOf) can consume.

Unlike a naive flatten, this preserves the underlying type when an allOf wraps a
non-object (a $ref to a string/array) -- the anti-pattern `allOf:[{$ref}], description:`
common in the PB spec (SPEC-GAP #16/#17). Keeps $refs that don't need merging.
"""
import json, copy, sys

spec = json.load(open(sys.argv[1]))

def resolve(ref):
    t = spec
    for seg in ref.lstrip('#/').split('/'):
        t = t[seg]
    return t

# Keys that only mean something on the member being merged, so they never carry
# to the result. Everything else does: dropping a keyword makes the provider
# more permissive than the API, which is invisible until a practitioner hits a
# 400 at apply. maxItems went missing that way long enough to lose the cap on 47
# references (TW-53749).
STRUCTURAL_KEYS = ('allOf', 'oneOf', 'anyOf', 'not', 'discriminator',
                   'properties', 'required', '$ref', 'type')

# Prose, unlike a constraint, does not belong to the type — it belongs to the
# place the type is used. The common shape is
# `allOf:[{$ref: Shared}, {description: "what this usage means"}]`, and only the
# inline member knows that. Taking the $ref's would publish the shared type's
# own wording and its internal vocabulary: every id list would read "A
# collection of up to 1000 unique Pulid strings" instead of "Full list of users
# for replacement", and an attribute with no inline description would gain one
# that describes something else.
INLINE_ONLY = ('description', 'title')

def merge_allof(node, depth, stack):
    base = {k: copy.deepcopy(v) for k, v in node.items() if k != 'allOf'}
    props, required, merged_type, extra = {}, [], None, {}
    for mem in node['allOf']:
        m, inline = mem, '$ref' not in mem if isinstance(mem, dict) else True
        if isinstance(m, dict) and '$ref' in m:
            ref = m['$ref']
            if ref in stack:        # cycle guard: leave merged as-is
                continue
            m = flatten(copy.deepcopy(resolve(ref)), depth + 1, stack | {ref})
        else:
            m = flatten(copy.deepcopy(m), depth + 1, stack)
        if isinstance(m.get('properties'), dict):
            props.update(m['properties'])
        for r in m.get('required', []):
            if r not in required:
                required.append(r)
        if m.get('type') and m['type'] != 'object' and merged_type is None:
            merged_type = m['type']
        for k, v in m.items():
            if k in STRUCTURAL_KEYS or (k in INLINE_ONLY and not inline):
                continue
            if k not in extra or k in INLINE_ONLY:
                extra[k] = v
    result = dict(base)                       # keep siblings (description, etc.)
    if props:                                  # object composition
        result['type'] = 'object'
        result['properties'] = {**props, **result.get('properties', {})}
        merged_req = required + result.get('required', [])
        if merged_req:
            result['required'] = sorted(set(merged_req))
    elif merged_type:                          # allOf wrapping a scalar/array $ref
        result['type'] = merged_type
        for k, v in extra.items():
            result.setdefault(k, v)
    else:
        result.setdefault('type', 'object')
    return result

def flatten(node, depth=0, stack=frozenset()):
    if not isinstance(node, dict) or depth > 80:
        return node
    if 'allOf' in node:
        node = merge_allof(node, depth, stack)
    if isinstance(node.get('properties'), dict):
        node['properties'] = {k: flatten(v, depth+1, stack) for k, v in node['properties'].items()}
    if isinstance(node.get('items'), dict):
        node['items'] = flatten(node['items'], depth+1, stack)
    if isinstance(node.get('additionalProperties'), dict):
        node['additionalProperties'] = flatten(node['additionalProperties'], depth+1, stack)
    for comb in ('oneOf', 'anyOf'):
        if isinstance(node.get(comb), list):
            node[comb] = [flatten(x, depth+1, stack) for x in node[comb]]
    return node

# Flatten component schemas in place, then any inline schemas under paths.
for n, s in list(spec.get('components', {}).get('schemas', {}).items()):
    spec['components']['schemas'][n] = flatten(copy.deepcopy(s))

def walk(o):
    if isinstance(o, dict):
        for k, v in list(o.items()):
            if k == 'schema' and isinstance(v, dict):
                o[k] = flatten(copy.deepcopy(v))
            else:
                walk(v)
    elif isinstance(o, list):
        for x in o:
            walk(x)
walk(spec['paths'])

json.dump(spec, open(sys.argv[2], 'w'), indent=2)

# sanity: count residual allOf
def count_allof(o):
    n = 0
    if isinstance(o, dict):
        if 'allOf' in o: n += 1
        for v in o.values(): n += count_allof(v)
    elif isinstance(o, list):
        for x in o: n += count_allof(x)
    return n
print("residual allOf:", count_allof(spec))
