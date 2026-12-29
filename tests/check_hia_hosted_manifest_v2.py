#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Assemble the 12 hosted helpers and a distinct native manifest producer for their 15 records."""

import argparse
import ast
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROLE = runpy.run_path(str(HERE / "check_hia_worker_role_inventory.py"))
ordinary, digest, require = (ROLE[k] for k in ("ordinary", "digest", "require"))
REFERENCE = "a4c071e91e2294d3d4370aa16e57d31785541cf961f9183d1bbf3a631430fa1c"
SOURCE = "6191120f95706f3c8555a6850f251471673a071421ff0c90d2a94dab61e9039a"
TABLE = "25fe807f90da61c98ab4a2b50ed291064283df0ac287ad54a49515c2e3c9af1f"
BINDER = "57cf9b730580114af902d99499216cffaff5af3b94f470f59984bb570c6a6b42"
REQUEST = b"HIAHMF02"
TABLE_TAG = b"HIAHMT02"
NAMES = ("agent_binary64_format", "agent_binary64", "agent_data_json", "agent_identity", "execution_budget",
         "owned_lease_transition", "retirement_state", "slot_ledger", "slot_result", "worker_request",
         "worker_report", "json_wire")
PLATFORM = dict(target="linux-x86_64-lp64", abi="hia-byte-six-argument-v1")
PACKER = "7f8435e4aba77cdb2b97c9a871e43ab9e964f6eb6a304caaf2b9b5f6da0eeded"
INSTALLER = "ec0ed37bda9d27dfdd483a5a0cb36e70559c2e3bc907e9edc166e48f9c89f295"
WHEEL = "hia_core-0.3.0-py3-none-any.whl"
WHEEL_PIN = "ce8b385a539709ef967634f48a7cd83bf9d514be2d4f0862e73490c9bef11709"
COLLECTION = "b6c7260c86c22902857d29f773ac5ac079c62cfa287cab19fa23426deb7cf916"
CATALOG = "HIA_AGENT_NATIVE_TOOL_CATALOG.json"
IDENTITY = dict(backend_sha256="9b6605202e8cc906128ad3f68b8ed43ca815486de5002d9afdde536565070991",
                worker_sha256="e57c0f104c84890f5f4d231ab4d80bfb9d375b1a247058eb07734ce8825e5f41",
                catalog_sha256=ROLE["CATALOG"],
                native_helpers_sha256="9e1d4800a8696ae2057db93eefac22767249e5a2a8894623f7a7de8af394dacb")


def check(args):
    for tree, revision in ((args.archive, ROLE["ARCHIVE"]), (args.current, ROLE["CURRENT"])):
        require(tree.is_absolute() and tree.resolve(strict=True) == tree, "canonical checkout required")
        for sub, expected in ((["rev-parse", "HEAD"], revision), (["status", "--porcelain"], "")):
            result = subprocess.run(["git", "--no-replace-objects", "-C", tree, *sub],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=True,
                                    env={"PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0"})
            require(result.stdout.decode().strip() == expected, "checkout differs")
    require(digest(ordinary(args.compiler)) == ROLE["CURRENT_ELF"], "wrong current compiler")
    policy = HERE / "hia_collection_prepare.py"
    require(digest(ordinary(policy)) == REFERENCE, "reference inventory differs")
    reference = runpy.run_path(str(policy))
    # Use independent non-wheel pins only. Rebuild the wheel from CURRENT.
    return {name: value for name, value in reference["INVENTORY"].items() if name != WHEEL}


def put(path, raw, pin, mode=0o400):
    require(digest(raw) == pin, "unexpected bytes " + path.name)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    require(ordinary(path, 12 << 20) == raw, "file readback differs")


def machine(program, raw, cwd, *args, status=0, diagnostic=False):
    p = subprocess.run([program, *args], input=raw, cwd=cwd, env={"PATH": ""}, capture_output=True, timeout=90)
    require(p.returncode == status and (diagnostic or not p.stderr) and bool(p.stdout) == (status == 0),
            "native status or streams differ")
    return p


def render(entries):
    from tools.generate_hia_worker_manifest import (
        POLICY_SOURCE, native_source_policy, sha_source, total_scalar_functions, LinkerBuilder,
        compact_authoring_cfg, render_assembly)
    payload = b"".join(record.encode() for record in entries)
    table = struct.pack("<8s3Q", TABLE_TAG, 1, len(entries), 32 + len(payload)) + payload
    require(digest(table) == TABLE, "table differs")
    pin = sha256(table).digest()
    policy = native_source_policy(POLICY_SOURCE)
    for name, value in dict(MAGIC_REQUEST=REQUEST, MAGIC_TABLE=TABLE_TAG, MAGIC_SPI=b"HIASPI01",
                            MAGIC_INPROCESS=b"HIAINP01").items():
        policy = policy.replace(name, str(int.from_bytes(value, "little")))
    policy += "\ndef table_pin(o:mutbuf) -> u64:\n"
    for offset in range(0, 32, 8):
        word = int.from_bytes(pin[offset:offset + 8], "little")
        policy += f"    if get(o, {offset}) != {word}:\n        return 0\n"
    policy += "    return 1\n" + sha_source()
    nodes = ast.parse(policy).body
    names = {n.name: "f" + str(i) for i, n in enumerate(nodes)}
    signatures = {n.name: ([a.annotation.id for a in n.args.args], n.returns.id) for n in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        b = LinkerBuilder(node, names, signatures, total)
        b.statements(node.body)
        functions.append(dict(name=names[node.name], params=[b.param(a) for a in b.params], returns=[b.returns],
                              effects=["read", "write", "trap"], entry="b0", blocks=b.blocks))
    document = compact_authoring_cfg(dict(schema="hepta.hia.program.v9", module="hosted_worker_manifest_v2",
                                           functions=functions))
    source = render_assembly(document).encode()
    require(digest(source) == SOURCE, "manifest assembly differs")
    return source, table


def bundles(entries, expected):
    from tools.generate_hia_worker_manifest import Recipe
    for mode, name, children in ((2, "helpers_bundle.json", range(10)), (3, "report_bundle.json", (10, 11)),
                                 (4, "worker-bundle.json", (12, 13))):
        rows = [entries[i] for i in children]
        record = Recipe(mode, 0, [r.output_path for r in rows], output_path=name)
        for i, child in enumerate(rows):
            record.child(i, child.mode, child.role)
            record.exact_digest(i, expected[child.output_path])
        if mode == 2:
            helpers = [dict(manifest_path=child.output_path, manifest_sha256=record.digest(i),
                            selector="HEPTA_HIA_" + NAMES[i].upper() + "_MANIFEST") for i, child in enumerate(rows)]
            doc = dict(schema="hepta.hia.native-helpers.v1", helpers=helpers, **PLATFORM)
        elif mode == 3:
            doc = dict(schema="hepta.hia.worker-report-bundle.v1", policy_manifest=record.pieces[0],
                       policy_manifest_sha256=record.digest(0), wire_manifest=record.pieces[1],
                       wire_manifest_sha256=record.digest(1))
        else:
            doc = dict(schema="hepta.hia.native-helpers.v2", helpers_bundle=record.pieces[0],
                       helpers_bundle_sha256=record.digest(0), report_bundle=record.pieces[1],
                       report_bundle_sha256=record.digest(1), **PLATFORM)
        record.json(doc)
        entries.append(record)


def native_records(args, stage, expected):
    from tools.generate_hia_worker_manifest import image_recipe
    base = args.current / "examples/hia_bootstrap"
    out = args.output

    def assemble(raw):
        return machine(args.compiler, raw, out).stdout

    compiler = assemble(ordinary(base / "selfhost.hepta"))
    require(digest(compiler) == ROLE["CURRENT_FLAT"], "compiler did not reproduce itself")
    packer = assemble(ordinary(base / "source_build_packer.hepta"))
    entries = []
    parts = {}
    for i, stem in enumerate(NAMES, 1):
        path = "slot_status_result.hepta" if stem == "slot_result" else stem + ".hepta"
        src = ordinary(base / path)
        binary = assemble(src)
        leaf = stem.replace("_", "-")
        name = leaf + ".image.bin"
        put(stage / name, binary, expected[name])
        r = image_recipe(1, i, "hepta.hia." + leaf + "-native.v1", name, stem + ".json")
        parts[r.output_path] = (src, binary, compiler)
        for k, value in enumerate(parts[r.output_path]):
            r.exact_digest(k, digest(value))
        entries.append(r)
    bundles(entries, expected)
    source, table = render(entries)
    put(out / "hosted_worker_manifest_v2.hepta", source, SOURCE)
    put(out / "tables.hiastd", table, TABLE)
    policy = assemble(source)
    binary = ROLE["packed"](packer, policy, compiler, packer)
    binder = out / "binder"
    put(binder, binary, BINDER, 0o500)
    calls = []
    negative = []
    for recipe in entries:
        name = recipe.output_path
        if recipe.mode == 1:
            values = parts[name]
        else:
            values = [ordinary(stage / k) for k in recipe.pieces]

        def frame(items):
            header = struct.pack("<8s3Q", REQUEST, recipe.mode, recipe.role, len(items) + 1)
            return header + b"".join(struct.pack("<Q", len(x)) + x for x in (*items, table))

        wire = frame(values)
        data = machine(binder, wire, out, "build").stdout
        put(stage / name, data, expected[name])
        calls.append(dict(name=name, input=digest(wire), output=digest(data), bytes=len(data)))
        controls = [("table", wire[:-1] + bytes([wire[-1] ^ 1])), ("old_protocol", b"HIAWMF03" + wire[8:])]
        for i, part in enumerate(values):
            changed = list(values)
            changed[i] = bytes([part[0] ^ 1]) + part[1:]
            controls.append(("input-" + str(i), frame(changed)))
        for label, wrong in controls:
            machine(binder, wrong, out, "build", status=16)
            negative.append((name, label))
    catalog = ordinary(args.current / "docs" / CATALOG)
    put(stage / CATALOG, catalog, expected[CATALOG])
    require(len(json.loads(catalog)["tools"]) == 12 and len(calls) == 15 and len(negative) == 80,
            "unexpected catalog, records or controls")
    require({p.name for p in stage.iterdir()} == set(expected), "unexpected helper inventory")
    require(ordinary(binder) == binary, "manifest executable changed")
    return dict(source_sha256=SOURCE, table_sha256=TABLE, binder_sha256=BINDER, binder_bytes=len(binary),
                helpers=len(NAMES), manifests=calls, control_count=len(negative), all_rejected_without_output=True)


def build_wheel(args):
    # Match the source-owned package resource list without importing a Worker.
    keys = ("DISCOVERY_FILES", "NATIVE_SOURCE_FILES", "SOURCE_BUILD_FILES", "COMPILER_BUILD_FILES",
            "SCALAR_LEAF_BUILD_FILES", "PUBLICATION_BUILD_FILES", "BACKEND_BUILD_FILES", "EMITTER_BUILD_FILES",
            "BYTE_WRAPPER_BUILD_FILES", "MACHINE_OBJECT_BUILD_FILES", "EXECUTION_OBSERVATION_BUILD_FILES",
            "CONTINUATION_BUILD_FILES", "OBJECT_VALIDATION_FILES")
    root, out = args.current, args.output
    tree = ast.parse(ordinary(root / "hepta/hia_agent_contract.py"))
    paths = ["setup.py", "pyproject.toml", *sorted(p.relative_to(root).as_posix()
                                                 for p in (root / "hepta").glob("*.py"))]
    for key in keys:
        stmt, = [v for v in tree.body if isinstance(v, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == key for t in v.targets)]
        paths.extend(("docs/" if key == "DISCOVERY_FILES" else "") + item for item in ast.literal_eval(stmt.value))
    require(len(paths) == len(set(paths)) == 534, "changed wheel source inventory")
    with TemporaryDirectory(dir=out) as tmp:
        for name in paths:
            require(not Path(name).is_absolute() and ".." not in Path(name).parts, "unsafe resource path")
            target = Path(tmp) / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes(ordinary(root / name, 16 << 20))
            target.chmod(0o644)
        child = subprocess.run([sys.executable, "-IB", "setup.py", "bdist_wheel", "--dist-dir", out],
                               cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True, timeout=120,
                               env={"PATH": "/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp, "LANG": "C.UTF-8",
                                    "TZ": "UTC", "SOURCE_DATE_EPOCH": "1767225600"})
        require(child.returncode == 0, "wheel build failed")
    raw = ordinary(out / WHEEL, 10 << 20)
    require(digest(raw) == WHEEL_PIN, "wheel bytes differ, check the Python and setuptools versions")
    return raw


def install(args, stage, expected):
    root = args.output
    raw = build_wheel(args)
    put(stage / WHEEL, raw, WHEEL_PIN)
    expected = dict(expected, **{WHEEL: WHEEL_PIN})
    packer, installer = args.packer, args.installer
    require(digest(ordinary(packer)) == PACKER and digest(ordinary(installer)) == INSTALLER, "transport differs")
    result = machine(packer, b"", root, stage, diagnostic=True)
    package = result.stdout
    require(result.stderr == (COLLECTION + "\n").encode() and len(package) == 9078567
            and package[:8] == b"HIASET01", "package envelope differs")
    put(root / "worker.hiapack", package, COLLECTION)
    depot = root / "depot"
    depot.mkdir(mode=0o700)
    target = depot / COLLECTION
    table = b"".join(bytes([len(k)]) + k.encode("ascii") + bytes.fromhex(v) for k, v in sorted(expected.items()))
    trailer = struct.pack("<Q", len(package)) + b"HIAATT01"
    receipts = {}
    for op, extra in (("install", b""), ("verify", b""), ("attest", table + trailer)):
        reply = machine(installer, package + extra, root, op, depot, COLLECTION)
        receipts[op] = json.loads(reply.stdout)
        row = dict(schema="hepta.hia.release-set-install.v1", files=29, volumes=1, published=op == "install",
                   sha256=COLLECTION, bytes=len(package))
        if op == "attest":
            row["source_attested"] = True
        require(receipts[op] == row, "private collection receipt differs")
    changed = package + table[:-1] + bytes([table[-1] ^ 1]) + trailer
    machine(installer, changed, root, "attest", depot, COLLECTION, status=11)
    packed = machine(packer, b"", root, target, diagnostic=True)
    require(packed.stdout == package and packed.stderr == result.stderr, "repack differs")
    installed = root / "installed"
    installed.mkdir(mode=0o700)
    wheel = ordinary(target / WHEEL, 10 << 20)
    require(wheel == raw, "installed wheel differs")
    with ZipFile(BytesIO(wheel)) as z:
        require(len(z.namelist()) == len(set(z.namelist())) == 537, "wheel extent differs")
        for name in z.namelist():
            require(not Path(name).is_absolute() and ".." not in Path(name).parts, "unsafe wheel path")
            path = installed / name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            member = z.read(name)
            if name.startswith("hepta/"):
                require(member == ordinary(args.current / name.removeprefix("hepta/_data/"), 16 << 20),
                        "wheel source differs")
            else:
                require(name.startswith("hia_core-0.3.0.dist-info/"), "unexpected wheel asset")
            put(path, member, digest(member))
        profile = target / "worker-bundle.json"
        response = subprocess.run([sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                                   "--native-helpers-manifest", profile, "--expected-native-helpers-sha256",
                                   IDENTITY["native_helpers_sha256"], "--installation-manifest"],
                                  input=b"", cwd=installed, capture_output=True, timeout=120,
                                  env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC",
                                       "HOME": str(root), "TMPDIR": str(root)})
        require(response.returncode == 0 and not response.stderr and json.loads(response.stdout) == IDENTITY,
                "fresh hosted installation identity differs")
        require({p.relative_to(installed).as_posix() for p in installed.rglob("*") if p.is_file()}
                == set(z.namelist()), "wheel inventory changed")
        for name in z.namelist():
            require(ordinary(installed / name, 16 << 20) == z.read(name), "wheel member changed")
    require({p.name for p in target.iterdir()} == set(expected), "installed inventory differs")
    for k, v in expected.items():
        require(digest(ordinary(target / k, 10 << 20)) == v and ordinary(target / k, 10 << 20) ==
                ordinary(stage / k, 10 << 20), "installed member changed")
    return dict(wheel_sha256=WHEEL_PIN, wheel_members=537, receipts=receipts, identity=IDENTITY,
                repacked=True, changed_table_refused=True)


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    start = time.monotonic()
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("archive", "current", "compiler", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--packer", type=Path)
    parser.add_argument("--installer", type=Path)
    args = parser.parse_args()
    require((args.packer is None) == (args.installer is None), "supply both transport programs or neither")
    inventory = check(args)
    require(len(inventory) == 28, "expected twelve helpers, fifteen manifests and one catalog")
    out = args.output
    require(out.is_absolute() and not out.exists() and out.resolve() == out and
            not any(out.is_relative_to(p) for p in (args.archive, args.current)), "new private output required")
    out.mkdir(mode=0o700)
    sys.path.insert(0, str(args.archive))
    stage = out / "stage"
    stage.mkdir(mode=0o700)
    records = native_records(args, stage, inventory)
    package = install(args, stage, inventory) if args.packer else None
    require(check(args) == inventory, "reference changed")
    report = dict(schema="hepta.audit.native-hosted-manifest-producer.v2", hepta=ROLE["CURRENT"],
                  authoring_source=ROLE["ARCHIVE"], compiler=ROLE["CURRENT_ELF"], request=REQUEST.decode(),
                  records=records, package=package, elapsed_seconds=time.monotonic() - start,
                  native_worker_install_receipt=False, business_requests=0, activated=False)
    with (out / "report.json").open("x") as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
