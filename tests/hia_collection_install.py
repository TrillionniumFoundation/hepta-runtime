#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Install the pinned d458514 collection into an unused Linux x86-64 test directory."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import platform
import runpy
import stat
import struct
import subprocess
import sys
from zipfile import ZipFile


PINS = runpy.run_path(str(Path(__file__).resolve().with_name("hia_collection_prepare.py")))
COLLECTION, INVENTORY, IDENTITY = (PINS[k] for k in ("COLLECTION", "INVENTORY", "IDENTITY"))
PACK = "7f8435e4aba77cdb2b97c9a871e43ab9e964f6eb6a304caaf2b9b5f6da0eeded"
INSTALL = "ec0ed37bda9d27dfdd483a5a0cb36e70559c2e3bc907e9edc166e48f9c89f295"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, pin, *, installed=False):
    need(path.is_absolute() and path.resolve(strict=True) == path and path.is_file(), "expected original file")
    info = path.stat()
    need(info.st_nlink == 1 and 0 < info.st_size <= 10 << 20, "unexpected file extent or link count")
    if installed:
        need(stat.S_IMODE(info.st_mode) == 0o400, "unexpected installed mode")
    data = path.read_bytes()
    need(sha256(data).hexdigest() == pin, "file identity differs")
    return data


def put(path, data, mode=0o400):
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(mode)
    need(path.read_bytes() == data, "written file changed")


def relative(name):
    item = PurePosixPath(name)
    need(bool(item.parts) and not item.is_absolute() and ".." not in item.parts and str(item) == name,
         "invalid wheel member")
    return item


def install(package, packer, installer, output):
    need(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86-64 required")
    need(output.is_absolute() and output.resolve() == output and not output.exists(), "new private output required")
    data = checked(package, COLLECTION)
    pack = checked(packer, PACK)
    release = checked(installer, INSTALL)
    need(len(data) == 9072913 and data.startswith(b"HIASET01") and len(INVENTORY) == 29, "collection extent")
    output.mkdir(mode=0o700)
    depot = output / "depot"
    depot.mkdir(mode=0o700)
    destination = depot / COLLECTION
    put(output / "worker.hiapack", data)
    put(output / "pack", pack, 0o500)
    put(output / "install", release, 0o500)

    def native(op, payload, code=0):
        result = subprocess.run([output / "install", op, depot, COLLECTION], input=payload,
                                capture_output=True, timeout=30, cwd=output, env={"PATH": ""})
        need(result.returncode == code, "native collection status")
        if code:
            need(not result.stdout, "unexpected refusal output")
            return
        need(not result.stderr, "unexpected native diagnostic")
        row = json.loads(result.stdout)
        need(row.get("schema") == "hepta.hia.release-set-install.v1"
             and row["published"] is (op == "install") and row["files"] == 29 and row["volumes"] == 1
             and row["sha256"] == COLLECTION and row["bytes"] == len(data), "native collection receipt")
        return row

    records = {op: native(op, data) for op in ("install", "verify")}
    table = b"".join(bytes([len(k)]) + k.encode("ascii") + bytes.fromhex(v) for k, v in sorted(INVENTORY.items()))
    trailer = struct.pack("<Q", len(data)) + b"HIAATT01"
    records["attest"] = native("attest", data + table + trailer)
    need(records["attest"]["source_attested"] is True, "missing attestation")
    native("attest", data + table[:-1] + bytes([table[-1] ^ 1]) + trailer, 11)
    need({p.name for p in destination.iterdir()} == set(INVENTORY), "installed inventory")
    for name, pin in INVENTORY.items():
        checked(destination / name, pin, installed=True)
    again = subprocess.run([output / "pack", destination], input=b"", capture_output=True,
                           cwd=output, timeout=30, env={"PATH": ""})
    need(again.returncode == 0 and again.stdout == data and again.stderr == (COLLECTION + "\n").encode(),
         "native repack differs")
    installed = output / "installed"
    installed.mkdir(mode=0o700)
    wheel, = destination.glob("*.whl")
    raw = checked(wheel, INVENTORY[wheel.name], installed=True)
    with ZipFile(BytesIO(raw)) as archive:
        names = archive.namelist()
        need(len(names) == len(set(names)) == 535, "unexpected wheel inventory")
        for name in names:
            target = installed / relative(name)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            put(target, archive.read(name))
    response = subprocess.run([sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                               "--native-helpers-manifest", destination / "worker-bundle.json",
                               "--expected-native-helpers-sha256", IDENTITY["native_helpers_sha256"],
                               "--installation-manifest"], input=b"", cwd=installed, capture_output=True,
                              timeout=120, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC",
                                                "HOME": str(output), "TMPDIR": str(output)})
    need(response.returncode == 0 and not response.stderr and json.loads(response.stdout) == IDENTITY,
         "installed Worker identity differs")
    with ZipFile(BytesIO(raw)) as archive:
        need({p.relative_to(installed).as_posix() for p in installed.rglob("*") if p.is_file()} == set(names),
             "installed wheel inventory changed")
        for name in names:
            checked(installed / name, sha256(archive.read(name)).hexdigest(), installed=True)
    for name, pin in INVENTORY.items():
        checked(destination / name, pin, installed=True)
    checked(output / "worker.hiapack", COLLECTION, installed=True)
    return {"schema": "hepta.audit.installed-private-collection.v1", "receipts": records,
            "identity": IDENTITY, "entries": len(names), "altered_inventory_refused": True,
            "repacked_equal": True, "business_requests": 0, "production_activated": False}


def main():
    need(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "packer", "installer", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = install(args.package, args.packer, args.installer, args.output)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
