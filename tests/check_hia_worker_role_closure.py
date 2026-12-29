#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Rebuild the remaining historical roles and verify their measured byte boundaries."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import time

inventory = runpy.run_path(str(Path(__file__).with_name("check_hia_worker_role_inventory.py")))
require, ordinary, digest = (inventory[k] for k in ("require", "ordinary", "digest"))
ARCHIVE, CURRENT, COMPILER = (inventory[k] for k in ("ARCHIVE", "CURRENT", "COMPILER"))
COLD_RECORD = "51c3dbf91acd779efdaa459076005f0a38e6190eba382d58377db1fec5b434f8"
COLD_DIGEST = "d8dc2fd0770c60457af46112aa2ecff9a972df4a7224d3b13d14f162159e1039"
NOMINAL_JSON = "de1681674ab94c9c902863abe06e43fcf275a596d86302ad6047b0cc1c0cf3d9"
WORKSPACE_JSON = "e77bbb0efddae5ae624bea12629dc52e7cad0cb90c512f0c269bc2c991852240"
DERIVED = {"hia-typed-workspace-nominal.json": NOMINAL_JSON, "hia-typed-workspace.json": WORKSPACE_JSON}
ADDONS = ("hia-agent-evaluate-full-launcher", "hia-installed-worker-entry-pack")
BOOT = "examples/hia_bootstrap/"


def contract(fixture):
    prefix = "store/" + fixture["collection"]["sha256"] + "/"
    return {r["path"][len(prefix):]: r for r in fixture["worker"]["inventory"]["files"]
            if r["path"].startswith(prefix)}


def checked(path, row):
    raw = ordinary(path, limit=16 << 20)
    require(digest(raw) == row["sha256"] and len(raw) == row["bytes"], "role changed " + path.name)
    return raw


def observation(args):
    record = ordinary(args.cold_observation)
    require(digest(record) == COLD_RECORD, "different historical cold observation")
    data = json.loads(record)
    require(data["hepta"] == ARCHIVE and data["cold"]["sha256"] == COLD_DIGEST and
            all(data["generation"][k]["sha256"] == COMPILER for k in ("B1", "B2", "B3")),
            "different build generation")
    return bytes.fromhex(COLD_DIGEST)


class Native:
    def __init__(self, args):
        from tools.build_hia_json_preflight import current_sources
        from tools.build_hia_native_store_release import NativeReleaseSources
        self.root = args.archive
        self.builder = args.builder
        self.out = args.output
        self.out.mkdir(mode=0o700)
        self.cache = self.out / "kits"
        self.cache.mkdir(mode=0o700)
        self.pins = current_sources()
        require(len(self.pins) == 1888, "archived native source contract changed")
        self.observed = {}
        self.calls = 0
        self.compiler = self.call(self.builder, "compile", self.read(BOOT + "selfhost.hepta"))
        require(digest(self.compiler) == COMPILER, "archived compiler changed")
        self.builds = NativeReleaseSources(self.builder, self.group, self.sources, self.call)
        self.tools = self.builder, self.builds, self.call

    def read(self, name):
        require(name in self.pins, "input outside archived source inventory " + name)
        raw = ordinary(self.root / name, 16 << 20)
        require(digest(raw) == self.pins[name], "source changed " + name)
        self.observed[name] = digest(raw)
        return raw

    def sources(self, named):
        return {alias: self.read(BOOT + rel) for alias, rel in named.items()}

    def group(self, named):
        from tools.build_hia_source_build import _compiled_sources, _named_source_request
        src = self.sources(named)
        packet = self.call(self.builder, "sources", _named_source_request(src))
        return packet, _compiled_sources(packet, src), src

    def call(self, program, mode, data):
        require(mode in ("pack", "compile", "sources", "build", None), "unknown call mode")
        if type(program) is bytes:
            require(program[:4] == b"\x7fELF", "native image required")
            path = self.cache / digest(program)
            if not path.exists():
                with path.open("xb") as stream:
                    stream.write(program)
                path.chmod(0o500)
            require(ordinary(path, 16 << 20) == program, "executable changed")
        else:
            require(program == self.builder and digest(ordinary(program)) == inventory["BUILDER"], "builder changed")
            path = program
        cmd = [path] + ([mode] if mode else [])
        child = subprocess.run(cmd, cwd=self.out, input=data, capture_output=True, env={"PATH": ""}, timeout=180)
        require(child.returncode == 0 and not child.stderr and child.stdout, "native call refused")
        self.calls += 1
        return child.stdout

    def extra_role(self, name, expected):
        from tools.build_hia_source_build import _named_source_request
        from tools.build_hia_native_store_release import _member_with_object, _member_with_objects
        matches = [x for x in self.read(BOOT + "release_member_sources.tsv").decode("ascii").splitlines()
                   if x.startswith(name + "\t")]
        require(len(matches) == 1, "expected one native role recipe")
        _, packer, *args = matches[0].split("\t")
        plan = dict(a.split("=") for a in args)
        tag = b"HIAMUL01" if len(plan) > 1 else b"HIAIMG01"
        frame = _named_source_request(self.sources(plan), tag=tag)
        result = self.call(self.builds.kit("source_filter_member.hepta", packer), "build", frame)
        binary = (_member_with_objects(result, plan) if len(plan) > 1 else _member_with_object(result))[0]
        require(digest(binary) == expected[name]["sha256"], "extra native role differs " + name)
        return binary


def construct_components(n, expected, save, publish):
    from tools import build_hia_native_store_release as lib
    from tools.build_hia_agent_artifact_capture import UNIT
    from tools.build_hia_sqlite_components import CAPTURE_ADAPTERS, COMPONENT_TEMPLATES
    from tools.build_hia_sqlite_pager import verify_executable

    for fn, args in [(lib._stage_owned_reference, [n.compiler]), (lib._stage_read_carrier, []),
                     (lib._stage_agent_store, [n.compiler]), (lib._stage_safe_proof, [])]:
        fn(n.out, *n.tools, *args, n.pins, publish)
    linker = n.extra_role("hia-elf-link", expected)
    tools = lib._sqlite_build_tools(n.builder, linker, n.builds, n.call, n.pins)
    adapter, embed, link = tools
    capture = tuple(adapter(COMPONENT_TEMPLATES, i, s) for i, s in enumerate(CAPTURE_ADAPTERS, 2))
    source = n.read(BOOT + UNIT.replace("-", "_") + ".hepta")
    binary = link(b"HIASQLK1", (*capture, embed(b"HIASQCP1", 32, source)))
    verify_executable(binary, n.call(n.builder, "compile", source))
    save("hia-" + UNIT, binary)
    lib._stage_nominal_constructor(n.out, n.builds, publish, tools)


def core_products(n, expected, save):
    from tools import build_hia_core_edit as core, build_hia_core_static as static, build_hia_core_edit_link as link
    prover = checked(n.out / "hia-safe-core-prove", expected["hia-safe-core-prove"])
    codec = static.ReleaseCodec(n.tools)
    targets = {"hia-emit-object", "hia-import-assembly", "hia-prepare-edit-query", "hia-build-object"}
    for name, (binary, _) in static.build_products(n.tools, n.pins, compressor=codec).items():
        if name in targets:
            save(name, binary)
    for kind, (binary, _) in link.build_implementations(n.tools, n.pins, prover=prover, codec=codec).items():
        name = core.PROGRAMS[kind][0]
        if name in targets:
            proof = prover if kind == "build_object" else None
            if proof is not None:
                save("hia-worker-scalar-implementation", binary)
            image, details = static.pack_implementation(n.tools, n.pins, codec, binary, prover=proof)
            require(details["implementation_sha256"] == digest(binary), "inner program changed")
            if proof is not None:
                require(details["attached_prover_sha256"] == digest(proof), "attached verifier changed")
            save(name, image)


def typed_products(n, expected, save, cold_digest):
    from hepta.hia_typed_native_coordinator import PACKER, ROLE_SOURCES, ROLES, inspect_placement
    from tools.generate_hia_typed_native_coordinator_manifest import (
        AUTHORITY, CONTRACT, FRAME_BYTES, MAGIC, PRODUCT, PRODUCT_MANIFEST, PRODUCT_SOURCES, NOMINAL_MANIFEST, SOURCE)
    from tools.generate_hia_native_controller_release import FILTER_POLICY, WIDE_FILTER, FILTER_WIRE
    from tools.generate_hia_typed_native_coordinator_release import COMPILED
    snapshot = {k: n.read(k) for k in (*PRODUCT_SOURCES, CONTRACT)}
    images = {k: n.call(n.builder, "compile", snapshot[k]) for k in COMPILED}
    names = {f"unit-{i}.hepta": k.removeprefix(BOOT) for i, k in enumerate(COMPILED)}
    again = n.builds(names)[1]
    require(all(again[k] == images[BOOT + rel] for k, rel in names.items()), "typed images changed across builds")
    kit = n.builds.kit(FILTER_POLICY, WIDE_FILTER)

    def wide(image, data):
        program = n.call(kit, "build", struct.pack("<8s2Q", FILTER_WIRE, 2, len(image)) + image)
        return n.call(program, None, data)

    ordered = [images[ROLE_SOURCES[role]] for role, _, _ in ROLES]
    nominal = checked(n.out / "hia-nominal-constructor", expected["hia-nominal-constructor"])
    header = struct.pack("<8s10Q", b"HIATCP06", 6, 7, 4, *map(len, ordered), len(nominal)) + bytes(40)
    raw = wide(images[PACKER], header + b"".join(ordered) + nominal)
    save(PRODUCT, raw)
    prefix = len(raw) - sum(map(len, ordered)) - len(nominal)

    def pin(data):
        return sha256(data).digest()

    def parts(data):
        return struct.pack("<Q", len(data)) + pin(data)

    def format_json(mode, previous):
        wire = (struct.pack("<8s5Q", MAGIC, 1, mode, 6, len(PRODUCT_SOURCES), prefix) + pin(n.compiler)
                + cold_digest + pin(snapshot[AUTHORITY]) + pin(snapshot[CONTRACT]) + parts(raw)
                + parts(nominal) + pin(images[PACKER]) + previous + b"".join(map(parts, ordered))
                + b"".join(pin(snapshot[k]) for k in PRODUCT_SOURCES))
        require(len(wire) == FRAME_BYTES, "typed manifest wire changed")
        return wide(images[SOURCE], wire)

    first = format_json(1, bytes(32))
    second = format_json(2, pin(first))
    inspect_placement(raw, roles=json.loads(second)["roles"], nominal=json.loads(first), sources=snapshot)
    save(NOMINAL_MANIFEST, first)
    save(PRODUCT_MANIFEST, second)


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    started = time.monotonic()
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("archive", "current", "builder", "current-compiler", "cold-observation", "ordinary", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    fixture = inventory["check"](args)
    expected = contract(fixture)
    cold = observation(args)
    out = args.output
    require(out.is_absolute() and not out.exists() and out.resolve() == out and
            not any(out.is_relative_to(p) for p in (args.archive, args.current, args.ordinary)), "new output required")
    sys.path.insert(0, str(args.archive))
    from tools.build_hia_json_preflight import current_sources
    from tools.generate_hia_worker_evaluate_launcher import inventory as launcher
    from tools.generate_hia_worker_install_bind import PROFILE_IMAGES, REFERENCES
    profile = {row[1] for row in PROFILE_IMAGES} | {Path(row[1]).name for row in REFERENCES}
    capsule = set(launcher())
    required = profile | capsule
    require(len(profile) == 18 and len(capsule) == 172 and len(required) == 173, "role counts changed")
    previous = ordinary(args.ordinary / "report.json")
    report = json.loads(previous)
    require(report["archive"] == ARCHIVE and report["current"] == CURRENT and
            report["fixture"] == inventory["FIXTURE"], "different ordinary report")
    planned = {r["role"] for r in report["records"] if r["source"] == "archive"}
    require(len(planned) == 159 and planned < required, "ordinary plan changed")
    for key in planned:
        checked(args.ordinary / "archive" / key, expected[key])
    n = Native(args)
    extras = {}

    def publish(path, expected=None):
        data = ordinary(path, 16 << 20)
        require(expected is None or digest(data) == expected, "stage expectation differs")
        require(path.parent == out and path.name not in extras, "nonlocal or duplicate output")
        extras[path.name] = dict(bytes=len(data), sha256=digest(data))
        with (out / "roles.jsonl").open("a") as stream:
            stream.write(json.dumps({"name": path.name, **extras[path.name]}, sort_keys=True) + "\n")

    def save(name, data):
        path = out / name
        with path.open("xb") as stream:
            stream.write(data)
        publish(path)

    for key in ADDONS:
        save(key, n.extra_role(key, expected))
    construct_components(n, expected, save, publish)
    typed_products(n, expected, save, cold)
    core_products(n, expected, save)
    require(set(extras) == required - planned | set(ADDONS) | {f"module-{i}.bin" for i in range(4)},
            "missing or unexpected auxiliary member")
    different = []
    for key in sorted(required | extras.keys()):
        path = args.ordinary / "archive" / key if key in planned else out / key
        data = checked(path, expected[key] if key in planned else extras[key])
        if digest(data) != expected[key]["sha256"] or len(data) != expected[key]["bytes"]:
            require(key in DERIVED and digest(data) == DERIVED[key], "unexpected role difference " + key)
            different.append(key)
    require(set(different) == set(DERIVED), "typed manifest difference changed")
    require(current_sources() == n.pins and inventory["check"](args) == fixture and
            ordinary(args.ordinary / "report.json") == previous and observation(args) == cold, "inputs changed")
    summary = dict(schema="hepta.audit.worker-role-closure.v1", archive=ARCHIVE, current=CURRENT,
                   source_pins=len(n.pins), ordinary_report_sha256=digest(previous), programs=171,
                   fixture_sha256=inventory["FIXTURE"], profile_matches=len(profile - set(different)),
                   capsule_matches=len(capsule - set(different)), distinct_roles=len(required),
                   historical_observation=COLD_RECORD, cold_digest=COLD_DIGEST, cold_bytes_read=False,
                   different=different, extra=extras, native_calls=n.calls, elapsed_seconds=time.monotonic() - started,
                   complete_native_install=False, activated=False)
    with (out / "report.json").open("x") as stream:
        json.dump(summary, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
