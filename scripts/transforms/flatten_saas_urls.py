#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Flatten an access-and-data rule's saas urls to a plain list of strings.

The spec describes saas.specific.urls as an array of UrlInput objects:

    urls = [{ url = "https://example.com/*", strict_mode = true }]

strict_mode decides whether the server stores the URL as typed or normalizes it
(adding `*://` and `/*` for custom apps, `https://` for private ones). It
defaults to false, so by default the stored URL is not the URL that was sent.

Two reasons Terraform cannot carry it:

  - The read never echoes it. The GET returns urls as bare strings, so the
    provider has nothing to compare a configured strict_mode against and could
    never report drift on it or confirm an apply took effect.
  - With strict_mode false the server rewrites the URL, so the value read back
    differs from the value in the configuration and the resource plans a change
    on every run that can never converge.

So the attribute becomes a list of strings and the provider sends strict_mode
true for every URL, which makes the write verbatim and the round trip exact.
The practitioner writes the full pattern they want stored.

Note this differs from the dashboard, whose default is normalization: a rule
authored in the UI as `example.com` is stored as `*://example.com/*`, and the
same rule written in HCL must spell that out.

Scoped to this one property rather than to the UrlsInput schema, which is also
referenced by the PATCH addUrls/removeUrls fields and by a custom-application
schema that this provider does not generate.

Applied to the spec rather than the generated Go so it survives regeneration.
Runs after align_read_shapes.py, which points the rule read schema at
AccessAndDataPostApplications, so the resource and the data source both pick
this up from one edit.
"""
import json
import sys

SCHEMA = "AccessAndDataPostApplications"
PATH = ("saas", "specific", "urls")
CURRENT_REF = "UrlsInputLarge"

FLATTENED = {
    "type": "array",
    "uniqueItems": True,
    "minItems": 1,
    "maxItems": 15000,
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

node = schemas.get(SCHEMA, {}).get("properties", {})
for step in PATH[:-1]:
    node = node.get(step, {}).get("properties", {})
parent, leaf = node, PATH[-1]

current = parent.get(leaf)
if current is None:
    # The whole point of the transform is that this property exists and has the
    # wrong shape for Terraform. If the spec stops declaring it, the generated
    # schema changes shape silently, so fail instead.
    sys.exit(f"ERROR: {SCHEMA}.{'.'.join(PATH)} not found; the spec has changed shape")

if current.get("$ref", "").endswith("/" + CURRENT_REF):
    parent[leaf] = FLATTENED
    print(f"flattened {SCHEMA}.{'.'.join(PATH)} to a list of strings")
else:
    sys.exit(f"ERROR: {SCHEMA}.{'.'.join(PATH)} no longer refs {CURRENT_REF}; the spec has changed shape")

json.dump(spec, open(sys.argv[2], "w"))
