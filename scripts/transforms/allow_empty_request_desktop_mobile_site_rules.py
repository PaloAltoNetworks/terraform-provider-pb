#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Drop minItems from request_desktop_mobile_site.rules.

The spec says minItems: 1, but the API accepts rules = [] and returns it as [],
and the baseline customization rule ships with it. Left in, importing that rule
generates configuration that fails its own size validator. maxItems stays.

Usage: allow_empty_request_desktop_mobile_site_rules.py <spec-in.json> <spec-out.json>
"""
import json
import sys

spec = json.load(open(sys.argv[1]))

rules = spec["components"]["schemas"]["RequestDesktopMobileSiteControl"]["properties"]["rules"]
if "minItems" not in rules:
    sys.exit("RequestDesktopMobileSiteControl.rules has no minItems; remove this transform")
del rules["minItems"]

json.dump(spec, open(sys.argv[2], "w"))
print("dropped minItems from RequestDesktopMobileSiteControl.rules")
