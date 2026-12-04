#!/usr/bin/env python3
"""Derive the original public source modes from its exact retained Git tree."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess

COMMIT = "402031d0dd89fcbe2716c930d11c2d6bbf589eb4"
TREE = "3b37fefbe844e474a3bb17dc1c3f58cad92fa89f"
SOURCE_MANIFEST = "authoring/current_hia_catalog_v1/public_base/native/runtime_mcp_sources.json"
SOURCE_PIN = {"bytes": 324359, "sha256": "a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b"}
OUTPUT = "authoring/public_hia_owner/historical_source_modes.json"

def need(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def outputs(root):
    root = Path(root).resolve(strict=True)
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args])
    need(git("rev-parse", COMMIT + "^{tree}").strip().decode() == TREE, "Historical Git tree differs.")
    raw = (root / SOURCE_MANIFEST).read_bytes()
    need(pin(raw) == SOURCE_PIN, "Complete original source manifest differs.")
    sources = json.loads(raw)["sources"]
    need(len(sources) == 1539, "Complete original source domain differs.")
    entries = {}
    for record in git("ls-tree", "-rz", COMMIT).split(b"\0"):
        if not record:
            continue
        header, name = record.split(b"\t")
        mode, kind, blob = header.split()
        entries[name.decode()] = (mode.decode(), kind.decode(), blob.decode())
    rows = {}
    for name, expected in sources.items():
        selected = ("authoring/current_hia_catalog_v1/public_base/scripts/public_nine_build.py"
                    if name == "scripts/public_nine_build.py" else name)
        mode, kind, blob = entries[selected]
        need(kind == "blob" and mode in ("100644", "100755"), "Historical source type or mode differs.")
        path = root / selected
        info, content = path.lstat(), path.read_bytes()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve() == path
             and pin(content) == expected, "Complete historical source differs: " + selected)
        oid = hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()
        need(oid == blob, "Historical Git source bytes differ: " + selected)
        rows[name] = {"selected": selected, "git_mode": mode, "git_blob": blob}
    result = {"schema": "hepta.runtime.public-hia-owner.historical-git-modes.v1",
              "authority_commit": COMMIT, "authority_tree": TREE,
              "original_source_manifest": SOURCE_PIN, "sources": rows}
    return {OUTPUT: (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = outputs(args.runtime)[OUTPUT]
    with args.output.open("xb") as handle:
        handle.write(raw)
    print(json.dumps(pin(raw), sort_keys=True))

if __name__ == "__main__":
    main()
