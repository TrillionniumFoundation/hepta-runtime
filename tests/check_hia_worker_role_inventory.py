#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build actual historical Worker roles and compare the current source inventory."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time


ARCHIVE = "33c3a026adbe7e2c163dce1897e73e898da5aade"
CURRENT = "632c7a928a762b2de842fed56f4d658ad07ff675"
BUILDER = "a269d454dbad5ec5ed9b7ab2e2fa6c43b34ff58f0324ae2e234d84a6bc4071fb"
COMPILER = "cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03"
CATALOG = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9"
FIXTURE = "b317fd820bfe2deacc8f73797c737cf6d9630c16704157ad4bce294210d99be6"


CURRENT_ELF = "763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60"
CURRENT_FLAT = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def ordinary(path, limit=2 << 20):
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
            and path.stat().st_nlink == 1 and 0 < path.stat().st_size <= limit, "expected unaliased input")
    return path.read_bytes()


def check(args):
    for tree, rev in ((args.archive, ARCHIVE), (args.current, CURRENT)):
        require(tree.is_absolute() and tree.resolve(strict=True) == tree, "unaliased checkout required")
        for sub, expected in ((["rev-parse", "HEAD"], rev), (["status", "--porcelain"], "")):
            result = subprocess.run(["git", "--no-replace-objects", "-C", tree, *sub], capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=90, check=True,
                                    env={"PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0"})
            require(result.stdout.decode().strip() == expected, "source revision or working tree differs")
    require(digest(ordinary(args.builder)) == BUILDER, "historical source builder required")
    require(digest(ordinary(args.current_compiler)) == CURRENT_ELF, "current compiler ELF required")
    raw = ordinary(args.current / "tests/fixtures/hia_installed_release/prepared_worker_release_subject.json")
    require(digest(raw) == FIXTURE, "archived fixture differs")
    require(digest(ordinary(args.current / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")) == CATALOG,
            "current catalog differs")
    return json.loads(raw)


def put(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o500)
    require(ordinary(path) == raw, "new product changed")
    return path


def execute(program, mode, raw, output):
    process = subprocess.run([program, mode], cwd=output, env={"PATH": ""}, input=raw,
                             capture_output=True, timeout=120)
    require(process.returncode == 0 and not process.stderr and process.stdout, "native command refused")
    return process.stdout


def packed(code, *parts, tag=b"HIASBL01", capacity=4 << 20):
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    images = b"".join(parts)
    raw = tag + b"".join(struct.pack("<Q", len(x)) for x in parts) + images
    source = ctypes.create_string_buffer(raw)
    destination = ctypes.create_string_buffer(capacity + 16)
    image = NativeHiaJsonImage(code, digest(code))
    extent = image._checked_default_entry(source, len(raw), destination, capacity, None, 0)
    require(176 < extent <= capacity and source.raw == raw + b"\0"
            and destination.raw[capacity:] == bytes(16), "packer changed extents")
    binary = destination.raw[:extent]
    require(binary.startswith(b"\x7fELF") and binary.endswith(images), "wrong native kit")
    return binary


def native_current(args, root, out, recipes, names, contract):
    def compile_image(relative):
        result = subprocess.run([args.current_compiler], cwd=out, env={"PATH": ""}, input=ordinary(root / relative),
                                capture_output=True, timeout=120)
        require(result.returncode == 0 and not result.stderr and result.stdout, "current compiler refused")
        return result.stdout

    require(digest(compile_image("selfhost.hepta")) == CURRENT_FLAT, "current compiler did not reproduce")
    formats = {"hia-agent-store-init": (b"HIALPK01", 4 << 20),
               "hia-patch-result": (b"HIARCLI1", (2 << 20) + 4096)}
    require(set(names) == set(formats), "same-path roles changed")
    rows = {}
    for name in names:
        tag, capacity = formats[name]
        packer, plan = recipes[name]
        code = compile_image(packer)
        images = [compile_image(path) for path in plan.values()]
        raw = packed(code, *images, tag=tag, capacity=capacity)
        put(out / "direct" / name, raw)
        rows[name] = dict(image_bytes=len(raw), image_sha256=digest(raw), packer_sha256=digest(code),
                          inputs=list(plan.values()), object_sha256=list(map(digest, images)),
                          matches_fixture=digest(raw) == contract[name]["sha256"],
                          matches_old_compiler=raw == ordinary(out / "current" / name))
    return rows


def run(args):
    started = time.monotonic()
    fixture = check(args)
    out = args.output
    require(out.is_absolute() and not out.exists() and out.resolve() == out
            and not any(out.is_relative_to(p) for p in (args.archive, args.current)), "private new output required")
    out.mkdir(mode=0o700)
    for sub in ("kits", "archive", "current", "direct"):
        (out / sub).mkdir(mode=0o700)
    sys.path.insert(0, str(args.archive))
    from tools.build_hia_native_store_release import _member_with_object, _member_with_objects, _release_packer_schedule
    from tools.build_hia_source_build import _named_source_request
    from tools.generate_hia_worker_evaluate_launcher import inventory
    from tools.generate_hia_worker_install_bind import PROFILE_IMAGES, REFERENCES
    base = args.archive / "examples/hia_bootstrap"
    current = args.current / "examples/hia_bootstrap"
    roles = [row[1] for row in PROFILE_IMAGES] + [Path(row[1]).name for row in REFERENCES]
    capsule = list(inventory())
    requested = sorted(set(roles + capsule))
    require(len(roles) == 18 and len(capsule) == 172 and len(requested) == 173, "role counts changed")
    prefix = "store/" + fixture["collection"]["sha256"] + "/"
    contract = {r["path"][len(prefix):]: r for r in fixture["worker"]["inventory"]["files"]
                if r["path"].startswith(prefix)}
    require(set(requested) <= set(contract), "fixture lacks an original role")

    def compile_one(path):
        return execute(args.builder, "compile", ordinary(path), out)

    compiler = compile_one(base / "selfhost.hepta")
    require(digest(compiler) == COMPILER, "original compiler did not reproduce itself")
    base_packer = compile_one(base / "source_build_packer.hepta")
    manifest = ordinary(base / "release_member_sources.tsv")
    planner = put(out / "planner", packed(base_packer, compile_one(base / "source_release_member_plan.hepta"),
                                         compiler, base_packer))
    wire = execute(planner, "build", manifest, out)
    schedule = _release_packer_schedule(wire, lambda data: execute(planner, "build", data, out))
    recipes = {name: (packer, sources) for (name, packer, sources), _ in schedule}
    require(len(schedule) == len(recipes) == 207, "unexpected historical plan")
    planned = [role for role in requested if role in recipes]
    unplanned = [role for role in requested if role not in recipes]
    require(len(planned) == 159, "unexpected plan overlap")
    member_policy = compile_one(base / "source_filter_member.hepta")
    lookup = {}
    for path in args.current.rglob("*.hepta"):
        if path.is_file():
            lookup.setdefault(digest(ordinary(path)), []).append(path.relative_to(args.current).as_posix())
    names = sorted({file for key in planned for file in [recipes[key][0], *recipes[key][1].values()]})
    sources = {}
    for name in names:
        old_hash = digest(ordinary(base / name))
        new_hash = digest(ordinary(current / name)) if (current / name).is_file() else None
        sources[name] = dict(archived=old_hash, current=new_hash, same_bytes_anywhere=sorted(lookup.get(old_hash, [])))
    packers = sorted({recipes[role][0] for role in planned})
    equivalent_kit = [name for name in packers if sources[name]["current"]]

    def make_kit(job):
        root, folder, name = job
        image = packed(base_packer, member_policy, compiler, compile_one(root / name))
        path = put(out / "kits" / (folder + "-" + name.replace("/", "-")), image)
        return (folder, name), (path, digest(image))

    def make_role(job):
        name, folder = job
        packer, plan = recipes[name]
        kit, pin = kits[folder, packer]
        require(digest(ordinary(kit)) == pin, "kit changed")
        root = base if folder == "archive" else current
        inputs = {alias: ordinary(root / path) for alias, path in plan.items()}
        tag = b"HIAIMG01" if len(plan) == 1 else b"HIAMUL01"
        encoded = _named_source_request(inputs, tag=tag)
        result = execute(kit, "build", encoded, out)
        if len(inputs) == 1:
            binary, single = _member_with_object(result)
            images = {next(iter(plan)): single}
        else:
            binary, images = _member_with_objects(result, plan)
        require(binary.startswith(b"\x7fELF") and all(images[k] == compile_one(root / p) for k, p in plan.items()),
                "independent native compilation differs")
        put(out / folder / name, binary)
        expected = contract[name]
        return dict(role=name, source=folder, kit_sha256=pin, packer=packer, inputs=plan,
                    object_sha256={k: digest(v) for k, v in images.items()}, image_sha256=digest(binary),
                    image_bytes=len(binary), fixture_sha256=expected["sha256"],
                    matches_fixture=digest(binary) == expected["sha256"] and len(binary) == expected["bytes"])

    jobs = [(role, "archive") for role in planned]
    jobs.extend((role, "current") for role in planned
                if all(sources[path]["current"] for path in [recipes[role][0], *recipes[role][1].values()]))
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        kits = dict(pool.map(make_kit, [(base, "archive", name) for name in packers]
                             + [(current, "current", name) for name in equivalent_kit]))
        records = []
        with (out / "build.jsonl").open("x") as stream:
            for entry in pool.map(make_role, jobs):
                stream.write(json.dumps(entry, sort_keys=True) + "\n")
                stream.flush()
                records.append(entry)
    direct = native_current(args, current, out, recipes, [r["role"] for r in records if r["source"] == "current"],
                            contract)
    require(len(records) == len(jobs) and check(args) == fixture, "incomplete inventory")
    for row in records:
        require(digest(ordinary(out / row["source"] / row["role"])) == row["image_sha256"], "product changed")
    matched = {row["role"] for row in records if row["matches_fixture"] and row["source"] == "archive"}
    return dict(schema="hepta.audit.actual-worker-role-inventory.v1", archive=ARCHIVE, current=CURRENT,
                current_native=direct, current_compiler=CURRENT_ELF, current_flat=CURRENT_FLAT,
                builder=BUILDER, compiler=COMPILER, fixture=FIXTURE, archived_catalog=fixture["identity"]["catalog_sha256"],
                current_catalog=CATALOG, native_plan=digest(wire), table=digest(manifest),
                records=records, sources=sources, unplanned=unplanned,
                profile=dict(total=len(roles), rebuilt=len(set(roles) & set(planned)),
                             equal=len(set(roles) & matched), missing=sorted(set(roles) - set(planned))),
                capsule=dict(total=len(capsule), rebuilt=len(set(capsule) & set(planned)),
                             equal=len(set(capsule) & matched), missing=sorted(set(capsule) - set(planned))),
                rebuilt=len(planned), matches_fixture=len(matched),
                different=sorted(set(planned) - matched), current_inputs=[row["role"] for row in records
                                                                         if row["source"] == "current"],
                elapsed_seconds=time.monotonic() - started, original_fixture_executed=False,
                native_worker_selected=False, production_activated=False)


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("archive", "current", "builder", "current-compiler", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--jobs", type=int, choices=(1, 2, 3, 4), default=2)
    args = parser.parse_args()
    report = run(args)
    with (args.output / "report.json").open("x") as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(json.dumps({k: v for k, v in report.items() if k not in ("records", "sources")}, sort_keys=True))


if __name__ == "__main__":
    main()
