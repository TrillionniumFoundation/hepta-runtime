#!/usr/bin/env python3
"""Fetch two exact original members; never extract or decode held-out data."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile
import urllib.request

URL = "https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/342921898e8ce2cbb1a1a4a2cb1cbe85a715cbec/qualification/hcsn_sustained_20261128/rls_edit_raw/basis-parent-137.tar"
ARCHIVE_SHA = "012de46ecaf47d330e32b44ad8792b8189777cf58d2cd93c3156d0f9396ddb35"
MEMBERS = {
    "basis.npz": (2319209, "af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2"),
    "parent.pt": (3286207, "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4"),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def extract(raw, destination):
    if len(raw) != 6205440 or sha(raw) != ARCHIVE_SHA:
        raise ValueError("complete immutable archive identity differs")
    destination.mkdir(parents=True, exist_ok=False)
    retained = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        entries = archive.getmembers()
        for name, (size, expected) in MEMBERS.items():
            found = [entry for entry in entries if entry.name == name]
            if len(found) != 1 or not found[0].isfile() or found[0].size != size:
                raise ValueError("exact ordinary original member required: " + name)
            stream = archive.extractfile(found[0])
            if stream is None:
                raise ValueError("original member is unreadable: " + name)
            data = stream.read(size + 1)
            if len(data) != size or sha(data) != expected:
                raise ValueError("original member identity differs: " + name)
            with (destination / name).open("xb") as output:
                output.write(data)
            retained[name] = {"bytes": size, "sha256": expected}
    record = {"schema": "hepta.rank.original-member-capture.v1", "url": URL,
              "archive_sha256": ARCHIVE_SHA, "retained": retained,
              "held_members_extracted": False, "archive_payload_retained": False}
    with (destination / "CAPTURE.json").open("x") as output:
        json.dump(record, output, indent=2, sort_keys=True)
        output.write("\n")
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--archive", type=Path,
                        help="Already captured original archive, instead of network retrieval")
    args = parser.parse_args()
    if args.archive is not None:
        raw = args.archive.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=60) as response:
            raw = response.read(6205441)
    print(json.dumps(extract(raw, args.out), sort_keys=True))


if __name__ == "__main__":
    main()
