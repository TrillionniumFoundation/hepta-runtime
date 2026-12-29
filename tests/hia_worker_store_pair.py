#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Stage two real native store products in a new, unselected compatibility test."""

import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import time


ARCHIVE = "33c3a026adbe7e2c163dce1897e73e898da5aade"
LAUNCHER = "hia-agent-evaluate-full-launcher"
VERIFIER = "hia-release-set"
LAUNCHER_SHA = "2a23f944ea84d4fe862c0c4077e8701179abfb77c374bddfe929758764fd7647"
SOURCES = (
    "worker_evaluate_full_launcher", "worker_evaluate_full_capsule", "worker_launcher_flow_packer",
    "installed_worker_entry", "installed_worker_entry_packer", "worker_install_entry",
    "worker_install_entry_packer", "worker_install_entry_bind", "worker_install_owner",
    "worker_install_owner_packer", "worker_install_dag", "agent_read_launcher_packer",
)
helpers = runpy.run_path(str(Path(__file__).resolve().with_name("hia_hosted_receipt_v2.py")))
digest, require, capture = (helpers[key] for key in ("digest", "require", "capture"))


def archived(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical archive checkout required")

    def git(*argv):
        return subprocess.run(["git", "--no-replace-objects", "-C", path, *argv], capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=60, check=True,
                              env={"PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0"}).stdout
    require(git("rev-parse", "HEAD").decode().strip() == ARCHIVE
            and not git("status", "--porcelain", "--untracked-files=normal"), "changed historical source")


def native(path, pin, payload, *args, cwd, timeout=30):
    helpers["ordinary"](path, 1 << 20, pin)
    result = subprocess.run([path, *args], cwd=cwd, input=payload, capture_output=True,
                            timeout=timeout, env={"PATH": ""})
    require(not result.returncode, "native command refused")
    helpers["ordinary"](path, 1 << 20, pin)
    return result.stdout, result.stderr


def build(args):
    images, rows = {}, {}
    for label in SOURCES:
        source = args.archive / "examples/hia_bootstrap" / (label + ".hepta")
        raw = helpers["ordinary"](source, 1 << 20)[0]
        image, error = native(args.compiler, helpers["SEED"], raw, cwd=args.output)
        require(image and not error, "direct build failed")
        name = source.name.encode()
        row = struct.pack("<3Q", len(name), 0o400, len(raw)) + name + raw
        package = struct.pack("<8s2Q", b"HIAREL01", 1, 0) + row
        result, error = native(args.builder, helpers["BUILDER"], package, "build", cwd=args.output)
        expected = (struct.pack("<8s2Q", b"HIAREL01", 2, 0) + row
                    + struct.pack("<3Q", len(name) + 4, 0o400, len(image)) + name + b".bin" + image)
        require(result == expected and not error, "builder output differs from direct image")
        images[label] = image
        rows[label] = dict(source=digest(raw), image=digest(image), image_bytes=len(image), product=digest(result))

    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    from tools.build_hia_worker_flow import launcher_authority
    code, authority, packer = (images[k] for k in SOURCES[:3])
    packet = struct.pack("<8s2Q", b"HIADPK01", len(code), len(authority)) + code + authority
    source = ctypes.create_string_buffer(packet)
    result = ctypes.create_string_buffer((1 << 20) + 16)
    machine = NativeHiaJsonImage(packer, digest(packer))
    length = machine._checked_default_entry(source, len(packet), result, 1 << 20, None, 0)
    require(source.raw == packet + b"\0" and 0 < length <= 1 << 20
            and result.raw[1 << 20:] == bytes(16), "launcher packing changed extents")
    exe = result.raw[:length]
    require(digest(exe) == LAUNCHER_SHA and exe.endswith(code + authority)
            and launcher_authority(exe) == authority, "launcher authority or adapter differs")
    damaged = bytearray(exe)
    damaged[145] ^= 1
    try:
        launcher_authority(bytes(damaged))
    except ValueError:
        pass
    else:
        raise ValueError("changed adapter unexpectedly accepted")
    return exe, rows


def check(args):
    seals = ("F_ADD_SEALS", "F_GET_SEALS", "F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE")
    require(all(hasattr(fcntl, k) for k in seals), "Python with native fcntl sealing constants required")
    archived(args.archive)
    original = helpers["capture"](args.root / "inventory.json", 0o400, args.expected)
    cert = json.loads(original)
    require(cert["root"] == str(args.root / "private") and helpers["wire"](cert) == original
            and cert["schema"] == helpers["SCHEMA"], "original certificate differs")
    root = args.root / "private"
    old_pin = cert["collection"]
    require(helpers["inventory"](root, old_pin)[1] == cert["inventory"], "original wheel changed")
    require(args.output.is_absolute() and not args.output.exists() and args.output.resolve() == args.output
            and not args.output.is_relative_to(args.root), "new independent output required")
    args.output.mkdir(mode=0o700)
    sys.path.insert(0, str(args.archive))
    from tools import hia_worker_release_subject as subject
    from tools.generate_hia_worker_evaluate_launcher import inventory
    launch, rows = build(args)
    packer = helpers["release"]["PACK"]
    verifier = helpers["release"]["INSTALL"]
    put = helpers["release"]["put"]
    names = helpers["policy"](old_pin)
    source = root / "depot" / old_pin
    stage = args.output / "stage"
    stage.mkdir(mode=0o700)
    for name, pin in names.items():
        put(stage / name, capture(source / name, 0o400, pin))
    put(stage / VERIFIER, capture(root / "install", 0o500, verifier), 0o500)
    put(stage / LAUNCHER, launch, 0o500)
    names.update({LAUNCHER: LAUNCHER_SHA, VERIFIER: verifier})
    store = args.output / "store"
    store.mkdir(mode=0o700)
    raw, error = native(root / "pack", packer, b"", stage, cwd=args.output)
    pin = digest(raw)
    require(error == (pin + "\n").encode() and pin != old_pin, "new collection packaging differs")
    magic, version, volumes, count, manifest, size, _, reserved = struct.unpack_from("<8s7Q", raw)
    require((magic, version, volumes, count, size, reserved) == (b"HIASET01", 1, 1, 31, len(raw), 0)
            and 128 + 73 * count <= manifest <= 131072, "unexpected collection envelope")
    package = args.output / "test.hiapack"
    put(package, raw)
    expected = dict(schema="hepta.hia.release-set-install.v1", files=31, volumes=1, bytes=size, sha256=pin)
    receipt, diagnostic = native(root / "install", verifier, raw, "install", store, pin, cwd=args.output)
    require(not diagnostic and json.loads(receipt) == dict(expected, published=True), "private installation failed")
    installed = store / pin
    table = b"".join(bytes([len(k)]) + k.encode() + bytes.fromhex(v) for k, v in sorted(names.items()))
    attested = raw + table + struct.pack("<Q", size) + b"HIAATT01"
    attest, diagnostic = native(root / "install", verifier, attested, "attest", store, pin, cwd=args.output)
    require(not diagnostic and json.loads(attest) == dict(expected, published=False, source_attested=True),
            "staged files failed native attestation")
    require(set(p.name for p in installed.iterdir()) == set(names), "unexpected store inventory")
    files = {}
    for name, sha in sorted(names.items()):
        mode = 0o500 if name in (LAUNCHER, VERIFIER) else 0o400
        actual = capture(installed / name, mode, sha)
        files[name] = dict(mode=mode, bytes=len(actual), sha256=sha)
    packed, error = native(root / "pack", packer, b"", installed, cwd=args.output)
    require(packed == raw and error == (pin + "\n").encode(), "repacked archive differs")
    # Use the archived subject reader's real sealed verifier call. This is a
    # read-only check of the collection and cannot admit a Worker subject.
    with subject.directory(str(store)) as fd:
        verifier_raw = capture(installed / VERIFIER, 0o500, verifier)
        with package.open("rb") as stream:
            received = subject._read_only_call(verifier_raw, ["verify", "fd:" + str(fd), pin],
                                               deadline=time.monotonic() + 60, timeout=55,
                                               stdin=stream, inherited=(fd,))
    require(json.loads(received) == dict(expected, published=False), "sealed verifier receipt differs")
    require(capture(installed / LAUNCHER, 0o500, LAUNCHER_SHA) == launch, "launcher changed")
    from tools.build_hia_worker_flow import launcher_authority
    require(digest(launcher_authority(launch)) == rows[SOURCES[1]]["image"], "authority changed")
    changed = "0" * 64 if pin != "0" * 64 else "1" * 64
    with subject.directory(str(store)) as fd:
        with package.open("rb") as stream:
            try:
                subject._read_only_call(verifier_raw, ["verify", "fd:" + str(fd), changed],
                                        deadline=time.monotonic() + 60, timeout=55,
                                        stdin=stream, inherited=(fd,))
            except ValueError as exc:
                require("native read-only observation did not return" in str(exc), "unexpected verifier diagnostic")
            else:
                raise ValueError("wrong collection digest was accepted")
    require(capture(package, 0o400, pin) == raw and set(p.name for p in installed.iterdir()) == set(names),
            "stored package changed")
    for name, info in files.items():
        capture(installed / name, info["mode"], info["sha256"])
    roles = inventory()
    require(len(roles) == 172 and len(set(roles)) == 172, "unexpected historical role list")
    require(helpers["inventory"](root, old_pin)[1] == cert["inventory"], "original wheel changed")
    archived(args.archive)
    return dict(schema="hepta.audit.worker-store-component-pair.v1", status="PASS", archived_source=ARCHIVE,
                compiler=helpers["SEED"], builder=helpers["BUILDER"], hosted_collection=old_pin,
                collection=pin, manifest_sha256=digest(raw[:manifest]), bytes=size, members=count,
                dual_builds=rows, launcher=files[LAUNCHER], verifier=files[VERIFIER],
                installation_receipt=json.loads(receipt), attestation=json.loads(attest),
                sealed_collection_receipt=json.loads(received), sealed_receipt_sha256=digest(received),
                changed_adapter_refused=True, changed_archive_pin_refused=True, repacked_equal=True, original_inventory_unchanged=True, legacy_role_count=len(roles),
                matched_role_names=sorted(set(roles) & set(files)), missing_role_names=sorted(set(roles) - set(files)),
                launcher_executed=False, original_worker_entry_bound=False, selected_worker=False,
                production_activated=False, native_worker_install_receipt=False)


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    cli = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("root", "archive", "compiler", "builder", "output"):
        cli.add_argument("--" + key, required=True, type=Path)
    cli.add_argument("--expected", required=True)
    args = cli.parse_args()
    start = time.monotonic()
    result = check(args)
    result["elapsed_seconds"] = time.monotonic() - start
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
