# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

"""Write the static provider registry protocol files for one goreleaser build.

Usage: gen_registry.py <dist_dir> <public_key.asc> <fingerprint> <existing_versions_json_or_empty> <out_dir>

Writes .well-known/terraform.json, v1/providers/paloaltonetworks/pb/versions and one
v1/providers/paloaltonetworks/pb/<version>/download/<os>/<arch> file per platform.
"""
import json
import os
import sys

HOST = "terraform.dev-us.talon-sec.com"
NAMESPACE = "paloaltonetworks"
TYPE = "pb"
NAME = "terraform-provider-pb"

dist_dir, public_key_path, fingerprint, existing_versions_path, out_dir = sys.argv[1:6]

with open(os.path.join(dist_dir, "metadata.json")) as f:
    version = json.load(f)["version"]

with open(os.path.join(dist_dir, "artifacts.json")) as f:
    archives = [a for a in json.load(f) if a["type"] == "Archive"]

with open("terraform-registry-manifest.json") as f:
    protocols = json.load(f)["metadata"]["protocol_versions"]

shasums_name = f"{NAME}_{version}_SHA256SUMS"
shasums = {}
with open(os.path.join(dist_dir, shasums_name)) as f:
    for line in f:
        digest, filename = line.split()
        shasums[filename] = digest

with open(public_key_path) as f:
    ascii_armor = f.read()

release_url = f"https://{HOST}/releases/{version}"
provider_dir = os.path.join(out_dir, "v1", "providers", NAMESPACE, TYPE)


def write_json(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(content, f, indent=2)


write_json(os.path.join(out_dir, ".well-known", "terraform.json"), {"providers.v1": "/v1/providers/"})

platforms = []
for archive in archives:
    goos = archive["goos"]
    goarch = archive["goarch"]
    filename = archive["name"]
    platforms.append({"os": goos, "arch": goarch})
    write_json(os.path.join(provider_dir, version, "download", goos, goarch), {
        "protocols": protocols,
        "os": goos,
        "arch": goarch,
        "filename": filename,
        "download_url": f"{release_url}/{filename}",
        "shasums_url": f"{release_url}/{shasums_name}",
        "shasums_signature_url": f"{release_url}/{shasums_name}.sig",
        "shasum": shasums[filename],
        "signing_keys": {
            "gpg_public_keys": [{"key_id": fingerprint[-16:], "ascii_armor": ascii_armor}],
        },
    })

versions = []
if existing_versions_path:
    with open(existing_versions_path) as f:
        versions = [v for v in json.load(f)["versions"] if v["version"] != version]
platforms.sort(key=lambda p: (p["os"], p["arch"]))
versions.append({"version": version, "protocols": protocols, "platforms": platforms})
write_json(os.path.join(provider_dir, "versions"), {"versions": versions})

print(f"registry files for {version} ({len(platforms)} platforms) written to {out_dir}")
print("versions now published: " + ", ".join(v["version"] for v in versions))
