#!/usr/bin/env python3
# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Convert the OpenAPI spec from YAML to JSON, reading scalars as YAML 1.2 does.

PyYAML implements YAML 1.1, where unquoted on/off/yes/no are booleans and
2025-01-01T00:00:00Z is a timestamp. OpenAPI specs are YAML 1.2, where all of
those are strings. The production spec leaves them unquoted, so under 1.1 the
tracking log level enum [off, anonymized, on, enhanced] would become
[false, anonymized, true, enhanced] and the country code NO would become false.

Usage: yaml_to_json.py <spec.yml> <spec-out.json>
"""
import json
import re
import sys

import yaml


class Yaml12Loader(yaml.SafeLoader):
    pass


Yaml12Loader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag not in ("tag:yaml.org,2002:bool", "tag:yaml.org,2002:timestamp")]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
Yaml12Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))


def main(src, dst):
    with open(src) as f:
        spec = yaml.load(f, Loader=Yaml12Loader)
    with open(dst, "w") as f:
        json.dump(spec, f)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
