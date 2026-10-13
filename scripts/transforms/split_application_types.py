#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Split the one type-parameterized applications endpoint into per-type paths.

The spec exposes applications through a single CRUD surface keyed on a `type`
path segment:

    POST   /v1/applications/type/{type}
    GET    /v1/applications/type/{type}/{id}
    PATCH  /v1/applications/type/{type}/{id}
    DELETE /v1/applications/type/{type}/{id}

Every operation refers to a discriminated union: the create body is
CreateOrReplaceAppInput (custom | private | non-web | localdesktop), the read is
ApplicationItem (six variants), the patch is PatchAppInput. collapse_discriminated_oneof.py
would merge each union into one object carrying every variant's fields, so a
single generated resource would mix custom-only `category` with private-only
`cidrs`/`primaryUrl`. That is not a resource a practitioner can reason about.

The API already defines a clean per-type schema for each variant on both sides
(CustomApplication / CustomApplicationInput, PrivateApplication /
PrivateApplicationInput, and the matching *PatchApplicationInput). So instead of
collapsing the union, this synthesizes a literal path per type wired straight to
that type's schemas:

    POST   /v1/applications/type/custom           -> CustomApplicationInput
    GET    /v1/applications/type/custom/{id}       -> CustomApplication
    PATCH  /v1/applications/type/custom/{id}       -> CustomPatchApplicationInput
    DELETE /v1/applications/type/custom/{id}

generator_config.yml points custom_application and private_application at these
literal paths, so each resource gets exactly its own fields. The shared
{type} paths are left in place for anyone who still wants the union.

urls carries the same asymmetry flatten_saas_urls.py documents for access-and-data
rules: the write schema (UrlsInput / PatchUrls) holds {url, strict_mode} objects
while the read returns bare strings, and strict_mode is never echoed. So the url
properties on the per-type write and patch inputs are flattened here to a plain
list of strings; the provider will send strict_mode true for every url, making
the write verbatim and the round trip exact. Scoped to the application inputs
rather than UrlsInput itself, which is shared with endpoints this does not touch.

Runs after flatten_allof.py (the per-type schemas are allOf compositions that are
already flattened in components by then) and before collapse_discriminated_oneof.py.
Applied to the spec, not the generated Go, so it survives regeneration.
"""
import copy
import json
import sys

# type segment -> (create input schema, read schema, patch input schema).
TYPES = {
    "custom": ("CustomApplicationInput", "CustomApplication", "CustomPatchApplicationInput"),
    "private": ("PrivateApplicationInput", "PrivateApplication", "PrivatePatchApplicationInput"),
}

# The flattened url list. Mirrors flatten_saas_urls.py: stored exactly as written,
# no normalization, because the provider sends strict_mode true for every url.
FLATTENED_URLS = {
    "type": "array",
    "uniqueItems": True,
    "description": (
        "URL patterns for the application, stored exactly as written. Unlike the "
        "dashboard, no normalization is applied: write the full pattern, including "
        "the protocol and path wildcards (for example `*://example.com/*`). The "
        "per-application limit is configurable per tenant (default: 100, maximum: "
        "15000)."
    ),
    "items": {"type": "string"},
}

spec = json.load(open(sys.argv[1]))
schemas = spec.get("components", {}).get("schemas", {})
paths = spec.setdefault("paths", {})

base = "/v1/applications/type/{type}"
base_id = "/v1/applications/type/{type}/{id}"
if base not in paths or base_id not in paths:
    sys.exit(f"ERROR: {base} or {base_id} not in spec; the applications surface has changed shape")


def ref(name):
    return {"$ref": f"#/components/schemas/{name}"}


def flatten_urls(schema_name):
    # The per-type input/patch schemas carry a `urls` property that points at the
    # object-shaped UrlsInput/PatchUrls. Replace it with a plain string list.
    node = schemas.get(schema_name)
    if node is None:
        sys.exit(f"ERROR: {schema_name} missing from the spec; cannot flatten its urls")
    props = node.get("properties")
    if not isinstance(props, dict) or "urls" not in props:
        return  # not every patch shape must carry urls; leave alone
    props["urls"] = copy.deepcopy(FLATTENED_URLS)


def params_without_type(op):
    # Drop the {type} path parameter: the literal path fixes the type, so no
    # attribute for it should reach the schema.
    kept = []
    for p in op.get("parameters", []):
        resolved = p
        if isinstance(p, dict) and "$ref" in p:
            seg = p["$ref"].lstrip("#/").split("/")
            node = spec
            for s in seg:
                node = node[s]
            resolved = node
        if resolved.get("name") == "type" and resolved.get("in") == "path":
            continue
        kept.append(p)
    return kept


post_src = paths[base]["post"]
get_src = paths[base_id]["get"]
patch_src = paths[base_id].get("patch")
delete_src = paths[base_id]["delete"]

made = []
for t, (create_in, read_out, patch_in) in TYPES.items():
    for name in (create_in, read_out, patch_in):
        if name not in schemas:
            sys.exit(f"ERROR: {name} missing from the spec; cannot build the {t} application paths")
    flatten_urls(create_in)
    flatten_urls(patch_in)

    post = copy.deepcopy(post_src)
    post["operationId"] = f"Create{t.capitalize()}Application"
    post["parameters"] = params_without_type(post)
    post["requestBody"]["content"]["application/json"]["schema"] = ref(create_in)

    get = copy.deepcopy(get_src)
    get["operationId"] = f"Get{t.capitalize()}ApplicationByID"
    get["parameters"] = params_without_type(get)
    get["responses"]["200"]["content"]["application/json"]["schema"] = ref(read_out)

    delete = copy.deepcopy(delete_src)
    delete["operationId"] = f"Delete{t.capitalize()}ApplicationByID"
    delete["parameters"] = params_without_type(delete)

    item = {"post": post}
    item_id = {"get": get, "delete": delete}
    if patch_src is not None:
        patch = copy.deepcopy(patch_src)
        patch["operationId"] = f"Patch{t.capitalize()}ApplicationByID"
        patch["parameters"] = params_without_type(patch)
        patch["requestBody"]["content"]["application/json"]["schema"] = ref(patch_in)
        item_id["patch"] = patch

    paths[f"/v1/applications/type/{t}"] = item
    paths[f"/v1/applications/type/{t}/{{id}}"] = item_id
    made.append(t)

json.dump(spec, open(sys.argv[2], "w"))
print(f"split applications into per-type paths: {', '.join(made)}")
