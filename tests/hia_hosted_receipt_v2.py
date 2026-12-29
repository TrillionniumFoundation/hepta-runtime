#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read a pinned private hosted Worker inventory. No Worker launch or activation."""

import argparse
import ctypes
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import stat
import struct
import subprocess
import sys
import time
from types import FunctionType
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
SCHEMA = "hepta.audit.hosted-worker-inventory.v2"
FILES = {
    "hia_collection_prepare.py": "a4c071e91e2294d3d4370aa16e57d31785541cf961f9183d1bbf3a631430fa1c",
    "hia_collection_install.py": "704f9524b244b416af8a97a2c109fb467299ffe6bf3bbf059027ea3ca66dbaa1",
    "hia_cross_host_lifecycle.py": "847c0c75a22ba77a145201aa410cce37a023b22e29379aef271558f1fc3960a4",
    "hia_selected_release_prepare.py": "977852284818c2b5473864fcb0ceaa9482ab383dd86d5783252413416721b2c0",
    "hosted_receipt_v2.hepta": "0c027a703318876cc798ae78dbeceb24b2ab0a7eb6b789405c8ac93adc8f7399",
}
SEED = "763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60"
BUILDER = "66a21421954541ebb16582ea24b36e67fcd0942173c177d7216a0a970c540cf1"
IMAGE = "164ced83f5a2627e3eabee0476f00e9d7508b1852d3698bbef3a5cbcac5dc267"
LEDGER = "b8c912b75456ed0858f71c770cca7b4f1355d7f5236c7175080552602290d1c3"
LEDGER_SOURCE = "699fc626434ab5420a938e6565a05e8c71f2add1697e2c970908b331b48eb46d"
LOCAL = "007ddeb80b1f12747d409a8d3fbb46095522643b7bfc673e6e8c9899b4f7979f"
WHEEL = "hia_core-0.3.0-py3-none-any.whl"
LOCAL_WHEEL = "0c9d1ffc4dc7382622767f7fd9d96d1be7d9b2a8b5645981ac122ca5b714568b"
HEADER = struct.pack("<3sBHBB", b"HD2", 29, 535, 12, 0)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode() + b"\n"


def load_dependencies():
    for name, pin in FILES.items():
        path = HERE / name
        require(path.resolve(strict=True) == path and digest(path.read_bytes()) == pin, "dependency differs")
    reader = runpy.run_path(str(HERE / "hia_selected_release_prepare.py"))
    release = runpy.run_path(str(HERE / "hia_collection_install.py"))
    return reader, release


reader, release = load_dependencies()
ordinary = reader["ordinary"]


def policy(collection):
    members = dict(release["INVENTORY"])
    if collection == LOCAL:
        members[WHEEL] = LOCAL_WHEEL
    else:
        require(collection == release["COLLECTION"], "unreviewed collection")
    return members


def directory(path, mode):
    info = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode, "invalid private directory")


def capture(path, mode, pin=None):
    raw, _ = ordinary(path, 10 << 20, pin)
    info = path.lstat()
    require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode, "unexpected file mode")
    return raw


def inventory(root, collection):
    directory(root, 0o700)
    require({p.name for p in root.iterdir()} == {"depot", "worker.hiapack", "pack", "install", "installed"},
            "unexpected installation entries")
    data = capture(root / "worker.hiapack", 0o400, collection)
    capture(root / "pack", 0o500, release["PACK"])
    capture(root / "install", 0o500, release["INSTALL"])
    base = root / "depot"
    directory(base, 0o700)
    store = base / collection
    require(set(base.iterdir()) == {store}, "unexpected collection")
    directory(store, 0o500)
    pins = policy(collection)
    require({p.name for p in store.iterdir()} == set(pins), "collection member list differs")
    rows = []

    def collect(path, pin):
        value = capture(path, 0o400, pin)
        rows.append(dict(name=path.relative_to(root).as_posix(), bytes=len(value), mode=0o400, sha256=digest(value)))
        return value

    for name in sorted(pins):
        value = collect(store / name, pins[name])
        if name == WHEEL:
            wheel = value
    tree = root / "installed"
    dirs = {tree}
    paths = set()
    with ZipFile(BytesIO(wheel)) as archive:
        for name in sorted(archive.namelist()):
            path = tree / release["relative"](name)
            paths.add(path)
            dirs.update(p for p in path.parents if p.is_relative_to(tree))
            require(collect(path, digest(archive.read(name))) == archive.read(name), "extracted wheel differs")
    require(len(paths) == 535 and len(rows) == 564, "wrong inventory length")
    for folder in dirs:
        directory(folder, 0o700)
        require(set(folder.iterdir()) == {p for p in paths | dirs if p.parent == folder}, "extra wheel entries")
    return data, dict(directories=sorted(str(p.relative_to(root)) for p in dirs), files=rows)


def build_gate(compiler, builder):
    source = HERE / "hosted_receipt_v2.hepta"
    assembly = ordinary(source, 1 << 16, FILES[source.name])[0]
    name = source.name.encode()

    def execute(path, pin, data, *args):
        ordinary(path, 1 << 20, pin)
        result = subprocess.run([path, *args], input=data, capture_output=True, timeout=30, env={"PATH": ""})
        require(result.returncode == 0 and not result.stderr, "native assembly refused")
        ordinary(path, 1 << 20, pin)
        return result.stdout

    image = execute(compiler, SEED, assembly)
    require(digest(image) == IMAGE, "unexpected direct image")
    row = struct.pack("<3Q", len(name), 0o400, len(assembly)) + name + assembly
    request = struct.pack("<8s2Q", b"HIAREL01", 1, 0) + row
    response = execute(builder, BUILDER, request, "build")
    expected = (struct.pack("<8s2Q", b"HIAREL01", 2, 0) + row
                + struct.pack("<3Q", len(name) + 4, 0o400, len(image)) + name + b".bin" + image)
    require(response == expected, "source-builder echo or image differs")
    return image, digest(response)


def measure(root, collection):
    data, contents = inventory(root, collection)
    pins = policy(collection)
    store = root / "depot" / collection
    table = b"".join(bytes([len(k)]) + k.encode("ascii") + bytes.fromhex(pins[k]) for k in sorted(pins))
    attested = data + table + struct.pack("<Q", len(data)) + b"HIAATT01"
    receipts = {}
    for op, payload in (("verify", data), ("attest", attested)):
        result = subprocess.run([root / "install", op, root / "depot", collection], input=payload, cwd=root,
                                capture_output=True, timeout=30, env={"PATH": ""})
        expect = dict(schema="hepta.hia.release-set-install.v1", files=29, volumes=1, published=False,
                      bytes=len(data), sha256=collection)
        if op == "attest":
            expect["source_attested"] = True
        require(result.returncode == 0 and not result.stderr and json.loads(result.stdout) == expect,
                "native inventory receipt differs")
        receipts[op] = expect
    identity = release["IDENTITY"]
    response = subprocess.run([sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                               "--native-helpers-manifest", store / "worker-bundle.json",
                               "--expected-native-helpers-sha256", identity["native_helpers_sha256"],
                               "--installation-manifest"], input=b"", cwd=root / "installed", capture_output=True,
                              timeout=120, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC",
                                                "HOME": str(root), "TMPDIR": str(root)})
    require(response.returncode == 0 and not response.stderr and json.loads(response.stdout) == identity,
            "hosted identity differs")
    require(inventory(root, collection) == (data, contents), "post-observation inventory differs")
    return dict(schema=SCHEMA, profile="hosted-python-sqlite-linux-x86_64-test-v2", root=str(root),
                packer=release["PACK"], installer=release["INSTALL"], receipts=receipts, identity=identity,
                inventory=contents, inventory_sha256=digest(wire(contents)), collection=collection, wheel=pins[WHEEL],
                gate_sha256=IMAGE, ledger_sha256=LEDGER, native_worker=False, production_activated=False,
                interpreter_sha256=digest(Path(sys.executable).resolve().read_bytes()))


def lane(cert):
    rows = cert["inventory"]["files"]
    require(len(rows) == 564, "wrong record count")
    return sha256(wire(cert)).digest() + b"".join(sha256(wire(row)).digest() for row in rows)


def invoke(image, raw):
    source = ctypes.create_string_buffer(raw + b"\xa1" * 16, len(raw) + 16)
    guard = b"\xc3" * 32
    work = ctypes.create_string_buffer(guard, 32)
    out = ctypes.create_string_buffer(guard, 32)
    code = image._checked_default_entry(source, len(raw), out, 16, work, 16)
    require(source.raw == raw + b"\xa1" * 16 and out.raw == work.raw == guard
            and digest(ctypes.string_at(image._image_address, image._image_size)) == IMAGE
            and code in (0, 1), "native reader modified input, guard or code")
    return code


def controls(gate, frame):
    refused = 0
    for offset in [*range(8), *range(8, len(frame), 32), len(frame) - 1]:
        raw = frame[:offset] + bytes([frame[offset] ^ 1]) + frame[offset+1:]
        require(invoke(gate, raw) == 1, "native reader missed changed byte")
        refused += 1
    for raw in (b"", frame[:7], frame[:8], frame[:-1], frame + b"x"):
        require(invoke(gate, raw) == 1, "native reader missed changed extent")
        refused += 1
    return refused


def verify(args):
    root = args.root / "private"
    raw = capture(args.root / "inventory.json", 0o400, args.expected)
    expected = json.loads(raw)
    require(raw == wire(expected) and expected["schema"] == SCHEMA and expected["root"] == str(root),
            "noncanonical or relocated inventory")
    collection = expected["collection"]
    measured = measure(root, collection)
    image, package = build_gate(args.compiler, args.builder)
    ledger = ordinary(args.ledger, 1 << 20, LEDGER)[0]
    require(not any(k == "hepta" or k.startswith("hepta.") for k in sys.modules), "preloaded HIA modules")
    sys.path.insert(0, str(root / "installed"))
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    from hepta.hia_installed_release_ledger_native import NativeInstalledReleaseLedger, LedgerRefusal
    from hepta import hia_installed_release_ledger_protocol as p
    require(all(Path(module.__file__).resolve().is_relative_to(root / "installed")
                for key, module in sys.modules.items() if key == "hepta" or key.startswith("hepta.")),
            "nonlocal HIA module")
    gate = NativeHiaJsonImage(image, IMAGE)
    gate.admitted_source_sha256 = FILES["hosted_receipt_v2.hepta"]
    frame = HEADER + lane(expected) + lane(measured)
    require(invoke(gate, frame) == 0 and raw == wire(measured), "hosted receipt refused")
    rejected = controls(gate, frame)
    try:
        reader["parse_subject"](raw, args.expected, {"catalog_sha256": measured["identity"]["catalog_sha256"]})
    except ValueError as error:
        require(str(error) == "supplied subject is not the installed native Worker profile", "unexpected v1 refusal")
    else:
        raise ValueError("v1 selector accepted a hosted certificate")
    # Pure transition over a synthetic local authority. No journal/lease/Worker operations.
    policy_image = NativeInstalledReleaseLedger(ledger, LEDGER, LEDGER_SOURCE)
    subject, inventory_pin = sha256(raw).digest(), bytes.fromhex(measured["inventory_sha256"])
    authority = sha256(b"private hosted v2 non-authorizing test").digest()
    init = p.request(p.INITIALIZE, 0, subject, lease=bytes.fromhex(collection), body=inventory_pin, job=authority)
    state = policy_image.transition(init, b"")
    view = p.snapshot(state)
    require(view["subject"] == args.expected and view["collection"] == collection
            and view["worker_inventory"] == inventory_pin.hex() and view["authority"] == authority.hex()
            and view["leases"] == [], "unexpected ledger bindings")
    changed = bytes([subject[0] ^ 1]) + subject[1:]
    try:
        policy_image.transition(p.request(p.OBSERVE, view["sequence"], changed), state)
    except LedgerRefusal as error:
        refused = error.code
    else:
        raise ValueError("ledger accepted a changed subject")
    require(policy_image.transition(p.request(p.OBSERVE, view["sequence"], subject), state) == state,
            "read-only observation changed the ledger")
    require(inventory(root, collection)[1] == measured["inventory"] and capture(
        args.root / "inventory.json", 0o400, args.expected) == raw, "inventory changed during verification")
    return dict(schema="hepta.audit.hosted-worker-inventory-observation.v2", status="PASS",
                private_inventory_sha256=args.expected, identity=measured["identity"], collection=collection,
                wheel=measured["wheel"], inventory_sha256=measured["inventory_sha256"],
                members=29, extracted_files=535, native_helpers=12, native_receipts=measured["receipts"],
                source_sha256=FILES["hosted_receipt_v2.hepta"], seed_sha256=SEED, builder_sha256=BUILDER,
                gate_sha256=IMAGE, native_image_bytes=len(image), source_builder_product_sha256=package,
                frame_bytes=len(frame), changed_frames_refused=rejected, native_v1_refused_hosted=True,
                unchanged_in_memory_observation=True, ledger_sha256=LEDGER,
                ledger_source_sha256=LEDGER_SOURCE, changed_ledger_subject_refusal=refused,
                synthetic_local_authority=True, persisted_ledger=False, production_activated=False,
                worker_requests=0, native_worker=False)


def prepare(args):
    root = args.root
    require(root.is_absolute() and root.resolve() == root and not root.exists(), "new private path required")
    members = policy(args.collection)
    root.mkdir(mode=0o700)
    # Only this fresh module instance sees a platform-specific wheel pair.
    # Neither the release source nor any prior installation changes.
    original = release["install"]
    install = FunctionType(original.__code__, dict(original.__globals__,
                                                   COLLECTION=args.collection, INVENTORY=members))
    receipt = install(args.package, args.packer, args.installer, root / "private")
    cert = measure(root / "private", args.collection)
    require(cert["identity"] == receipt["identity"] and all(
        receipt["receipts"][k] == v for k, v in cert["receipts"].items()), "installation changed")
    raw = wire(cert)
    release["put"](root / "inventory.json", raw)
    return dict(schema=SCHEMA, private_inventory_sha256=digest(raw), collection=args.collection, wheel=cert["wheel"],
                native_repacked_equal=receipt["repacked_equal"], source_attested=receipt["receipts"]["attest"]["source_attested"],
                altered_inventory_refused=receipt["altered_inventory_refused"], production_activated=False)


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    cli = argparse.ArgumentParser(allow_abbrev=False)
    actions = cli.add_subparsers(dest="action", required=True)
    fresh = actions.add_parser("prepare", allow_abbrev=False)
    check = actions.add_parser("verify", allow_abbrev=False)
    fresh.add_argument("--collection", required=True, choices=(LOCAL, release["COLLECTION"]))
    for name in ("package", "packer", "installer", "root"):
        fresh.add_argument("--" + name, type=Path, required=True)
    check.add_argument("--expected", required=True)
    for name in ("compiler", "builder", "ledger", "root"):
        check.add_argument("--" + name, type=Path, required=True)
    args = cli.parse_args()
    start = time.monotonic()
    report = prepare(args) if args.action == "prepare" else verify(args)
    report["elapsed_seconds"] = time.monotonic() - start
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
