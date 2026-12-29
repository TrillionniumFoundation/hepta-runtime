#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Materialize the reviewed a1cba58 wheel trial in a new private directory."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sys


PREPARE = "hia_collection_prepare.py"
INSTALL = "hia_collection_install.py"
ORIGINAL = {
    PREPARE: "3066be681d5004cdd25a3f070535626204af07409815f6b7afc6b71bad34eaed",
    INSTALL: "844be76ccd3f49154bb8b8e3137f767bf4b949034394a0b34d5e64a813151942",
    "hia_cross_host_lifecycle.py": "847c0c75a22ba77a145201aa410cce37a023b22e29379aef271558f1fc3960a4",
    "test_hia_collection_install.py": "508c69401957fdfdcd6cd7ff8690a2041e05fcc91b6f958a1df4c804df79a8da",
    "test_hia_collection_prepare.py": "365d92dfffa66843a6d987a891081281d8238ff7648d5a85a261da0598972296",
}
REVIEWED = {
    **ORIGINAL,
    PREPARE: "a4c071e91e2294d3d4370aa16e57d31785541cf961f9183d1bbf3a631430fa1c",
    INSTALL: "704f9524b244b416af8a97a2c109fb467299ffe6bf3bbf059027ea3ca66dbaa1",
}
CHANGES = {
    PREPARE: (
        ("d458514b6da89bdd1bdbee4576d32af46f5fbaae", "a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b"),
        ("a955dc817d5cdd09bff7b4091a9e30c380dd38b527f4847f1e40b8e2df761d33",
         "85bf9508a12985db8f156507d16b27a7950079a6d20cbecfbcbc8e08ab174c77"),
        ("217ea4560123b71e1605e0bbafcc917b645478821acfcd5a8807d06c52531fc3",
         "624e7ee00dfc81f2a6862948dfe051c42ab7b81c1f9d58dacae6439288938ac8"),
        ("895db452c3c4e9fbe2d9310f7feeaa5a7dcb8be74ed0024d858aad59d90f68b9",
         "69c127beb4155d07b388e2a46d8d5731bd82555b2d62c86edcd3c04229888ad5"),
        ("d458514", "a1cba58"),
    ),
    INSTALL: (("9072913", "9080550"), ("d458514", "a1cba58")),
}


def materialize(source, output):
    if not output.is_absolute() or output.resolve() != output or output.exists():
        raise ValueError("use an unused absolute private directory")
    files = {}
    for name, pin in ORIGINAL.items():
        path = source / name
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError("expected original file " + name)
        data = path.read_bytes()
        if sha256(data).hexdigest() != pin:
            raise ValueError("original digest differs for " + name)
        for old, new in CHANGES.get(name, ()):
            if data.count(old.encode()) != 1:
                raise ValueError("expected unique anchor in " + name)
            data = data.replace(old.encode(), new.encode())
        if sha256(data).hexdigest() != REVIEWED[name]:
            raise ValueError("reviewed digest differs for " + name)
        files[name] = data
    output.mkdir(mode=0o700)
    for name, data in files.items():
        path = output / name
        with path.open("xb") as stream:
            stream.write(data)
        path.chmod(0o400)
        if path.read_bytes() != data:
            raise ValueError("written program changed")
    return dict(REVIEWED)


if __name__ == "__main__":
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("use python3 -IB")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(materialize(Path(__file__).resolve().parent, args.output), sort_keys=True))
