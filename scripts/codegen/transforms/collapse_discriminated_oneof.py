#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Collapse discriminated oneOf into a single object schema.

tfplugingen-openapi does not support schema composition ("found N oneOf
subschema(s)"), and its failure mode is to skip the *entire resource*, not just
the offending attribute -- so one discriminated union anywhere under a resource
silently deletes that resource from the IR.

Terraform's type system has no sum type, so the idiomatic representation of a
discriminated union is a single object carrying the discriminator plus every
variant as an optional attribute:

    oneOf: [PinCode{method,pinCode}, Passkey{method,passkey}, Idp{method,identityProvider}]
      ->  {method (required, enum), pin_code?, passkey?, identity_provider?}

Only the discriminator stays required -- which variant object is required depends
on the discriminator's value, a constraint the schema can't express and the
provider enforces with validators instead.
"""
import json, copy, sys

spec = json.load(open(sys.argv[1]))


def resolve(ref):
    t = spec
    for seg in ref.lstrip('#/').split('/'):
        t = t[seg]
    return t


def collapse(node, depth=0):
    if not isinstance(node, dict) or depth > 80:
        return node

    if isinstance(node.get('oneOf'), list) and 'discriminator' in node:
        disc = node['discriminator']
        prop = disc.get('propertyName')
        branches = [resolve(b['$ref']) if '$ref' in b else b for b in node['oneOf']]

        props, variants = {}, []
        for b in branches:
            for name, sub in (b.get('properties') or {}).items():
                if name == prop:
                    continue
                if name not in props:
                    props[name] = copy.deepcopy(sub)
                    variants.append(name)

        # Discriminator: union the per-branch enums, else fall back to the
        # mapping keys, so the value space stays closed.
        values = []
        for b in branches:
            for v in ((b.get('properties') or {}).get(prop, {}) or {}).get('enum', []):
                if v not in values:
                    values.append(v)
        if not values:
            values = list((disc.get('mapping') or {}).keys())

        disc_schema = {'type': 'string', 'description': disc.get('description')
                       or f"Selects which of the following is set: {', '.join(variants)}."}
        if values:
            disc_schema['enum'] = values

        out = {k: copy.deepcopy(v) for k, v in node.items()
               if k not in ('oneOf', 'discriminator')}
        out['type'] = 'object'
        out['properties'] = {prop: disc_schema, **props}
        out['required'] = [prop]
        collapsed.append(node.get('title') or prop)
        node = out

    for key in ('properties', 'definitions'):
        if isinstance(node.get(key), dict):
            node[key] = {k: collapse(v, depth + 1) for k, v in node[key].items()}
    if isinstance(node.get('items'), dict):
        node['items'] = collapse(node['items'], depth + 1)
    if isinstance(node.get('additionalProperties'), dict):
        node['additionalProperties'] = collapse(node['additionalProperties'], depth + 1)
    for comb in ('oneOf', 'anyOf', 'allOf'):
        if isinstance(node.get(comb), list):
            node[comb] = [collapse(x, depth + 1) for x in node[comb]]
    return node


collapsed = []

for n, s in list(spec.get('components', {}).get('schemas', {}).items()):
    spec['components']['schemas'][n] = collapse(copy.deepcopy(s))


def walk(o):
    if isinstance(o, dict):
        for k, v in list(o.items()):
            if k == 'schema' and isinstance(v, dict):
                o[k] = collapse(copy.deepcopy(v))
            else:
                walk(v)
    elif isinstance(o, list):
        for x in o:
            walk(x)


walk(spec.get('paths', {}))

json.dump(spec, open(sys.argv[2], 'w'), indent=2)
print(f"collapsed {len(collapsed)} discriminated oneOf schema(s)")
