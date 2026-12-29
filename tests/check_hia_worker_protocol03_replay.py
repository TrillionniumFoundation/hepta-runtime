#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay selected native historical profile builders offline. No Worker invocation."""

import argparse
import fcntl
import subprocess
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import sys
import time

closure = runpy.run_path(str(Path(__file__).with_name("check_hia_worker_role_closure.py")))
inventory = closure["inventory"]
require, ordinary, digest = (inventory[k] for k in ("require", "ordinary", "digest"))
SUBJECT_RECORD = "6d2f03ed3a598f8b394f62b0f7fca86bef25ac0f0fe7cfad27028500031fbeba"
BOOT = "examples/hia_bootstrap/"
FIELDS = ("catalog_sha256", "backend_sha256", "worker_sha256", "native_helpers_sha256")
STAGES = ("helpers", "report", "execution_observation", "core_lowering", "core_emitter", "byte_wrapper",
          "machine_object", "profile", "identity", "evaluate_full")


def capture(native, data):
    count, = struct.unpack_from("<Q", data)
    pos = 8
    sources = {}
    for _ in range(count):
        a, b = struct.unpack_from("<2Q", data, pos)
        pos += 16
        name = data[pos:pos + a].decode("ascii")
        path = data[pos + a:pos + a + b].decode("ascii")
        pos += a + b
        sources[name] = native.read(path)
    require(len(sources) == count and pos == len(data), "capture shape changed")
    return sources


def expected_role(args, contract, name, ordinary_roles):
    require(name in contract and Path(name).name == name, "unlisted role")
    root = args.ordinary / "archive" if name in ordinary_roles else args.closure
    expected = dict(contract[name])
    if name in closure["DERIVED"]:
        expected["sha256"] = closure["DERIVED"][name]
    return closure["checked"](root / name, expected)


def observe_subject(args):
    raw = ordinary(args.subject_observation)
    require(digest(raw) == SUBJECT_RECORD, "different historical package observation")
    record = json.loads(raw)
    require(record["hepta"] == inventory["ARCHIVE"] and record["collection"]["format"] == "HIASET01"
            and record["collection"]["members"] == 373, "historical package metadata differs")
    return record


class Replay:
    def __init__(self, n, args, expected, observation):
        from tools.generate_hia_worker_evaluate_launcher import inventory as evaluate
        from tools.generate_hia_worker_install_bind import PROFILE_IMAGES, REFERENCES
        from tools.hia_worker_protocol_model import worker_model
        from tools.qualify_hia_default_worker_manifest import source_inventory
        self.n = n
        self.expected = expected
        self.args = args
        helpers = worker_model(args.archive, args.archive / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json")["helpers"]
        require(len(helpers) == 45, "wrong Worker protocol")
        self.installed = {key for h in helpers if h["installed"]
                          for key in (h["image_path"], h["name"] + "-manifest.json")}
        self.imported = set()
        self.stages = {}
        self.requests = Counter()
        self.products = {
            "worker-package-pin.bin": bytes.fromhex(observation["collection"]["sha256"]),
            "worker-roots.bin": struct.pack("<Q", 0), "selfhost.image.bin": n.compiler,
            "worker-source-inventory.bin": source_inventory(sorted(n.pins.items())),
        }
        self.profile = {row[1] for row in PROFILE_IMAGES} | {Path(row[1]).name for row in REFERENCES}
        self.capsule = set(evaluate())
        self.allowed = self.profile | self.capsule | set(closure["ADDONS"])
        require(len(self.allowed) == 175, "unexpected historical role set")
        self.ordinary_roles = set()
        for key in self.allowed:
            if (args.ordinary / "archive" / key).is_file():
                self.ordinary_roles.add(key)
            expected_role(args, expected, key, self.ordinary_roles)
        require(len(self.ordinary_roles) == 159 and len(self.installed) == 32,
                "ordinary roles or installed helper counts differ")

    def imported_value(self, key):
        if key in self.products:
            return self.products[key]
        if key in self.installed:
            return ("independent_image_or_manifest", key)
        require(key in self.allowed, "unexpected import " + key)
        data = expected_role(self.args, self.expected, key, self.ordinary_roles)
        self.imported.add(key)
        return data

    def discover(self, wire):
        # The original discovery adapter consumes a sealed descriptor. Recheck
        # its ordinary-pipe refusal and retain the whole native response frame.
        n = self.n
        path = self.args.ordinary / "archive/hia-agent-discovery"
        closure["checked"](path, self.expected[path.name])
        require(wire[:8] == b"HIADISPF", "discovery frame required")
        opts = dict(capture_output=True, timeout=30, env={"PATH": ""}, cwd=n.out)
        bad = subprocess.run([path], input=wire, **opts)
        require(bad.returncode == 2 and not bad.stdout and not bad.stderr, "pipe control changed")
        seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_WRITE
        fd = os.memfd_create("discovery", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        with os.fdopen(fd, "w+b") as stream:
            stream.write(wire)
            stream.flush()
            stream.seek(0)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == seals and os.pread(fd, len(wire), 0) == wire,
                    "input sealing failed")
            reply = subprocess.run([path], stdin=stream, **opts)
        require(reply.returncode == 0 and not reply.stderr and len(reply.stdout) > 40 and
                struct.unpack_from("<Q", reply.stdout)[0] == len(reply.stdout) - 8, "discovery frame refused")
        n.calls += 2
        self.sealed = dict(pipe_exit=bad.returncode, sealed_exit=reply.returncode, bytes=len(reply.stdout))
        return reply.stdout

    def stage(self, name, recipe):
        from tools.build_hia_native_store_release import _kit_with_objects
        from tools.build_hia_source_build import _compiled_sources, _named_source_request
        from tools.hia_worker_protocols import recipe_path
        from tools.generate_hia_native_filter import read_adapter_binding, verify_adapter
        n = self.n
        raw = n.read(recipe_path("03", name))
        require(recipe.binary() == raw, "archived native recipe did not reproduce")
        values = {}
        metadata = {}
        produced = []
        started = time.monotonic()
        calls = n.calls
        # Only the archived recipes above can reach this interpreter. The entry
        # stage stops at its independent ELF placement check before publication.
        for i, (op, identity, args, payload) in enumerate(recipe.nodes):
            value = None
            if op == 1:
                value = capture(n, payload)
            elif op == 2:
                original = values[args[0]]
                frame = _named_source_request(original)
                value = _compiled_sources(n.call(n.builder, "sources", frame), original)
            elif op == 3:
                frame = _named_source_request(values[args[0]], tag=b"HIAKOBJ1")
                value, metadata[identity] = _kit_with_objects(n.call(n.builds.composer, "build", frame))
            elif op == 4:
                parent, index, _ = args
                group = metadata.get(parent, values[parent])
                value = list(group.values())[index]
            elif op == 6:
                program, mode, wire = args
                require(mode in (0, 3), "unknown native action")
                data, binary = values[wire], values[program]
                if mode == 0:
                    require(digest(binary) in {self.expected[k]["sha256"]
                                              for k in ("hia-agent-discovery", "hia-installed-worker-entry-pack")},
                            "unexpected executable")
                else:
                    require(program in metadata, "native call requires source-built kit")
                self.requests[data[:8].decode("ascii")] += 1
                if mode == 0 and digest(binary) == self.expected["hia-agent-discovery"]["sha256"]:
                    value = self.discover(data)
                else:
                    value = n.call(binary, "build" if mode == 3 else None, data)
            elif op == 8:
                left, right = (values[k] for k in args)
                if type(right) is tuple:
                    key = right[1]
                    row = self.expected[key]
                    require(key in self.installed and digest(left) == row["sha256"] and len(left) == row["bytes"],
                            "installed helper differs")
                    self.products[key] = left
                else:
                    require(left == right, "recipe comparison failed")
            elif op == 10:
                require(name == "entry" and args[:2] == (2, 3) and i == 58, "unexpected entry verifier")
                binary, code, packer, adapter, entries, opcodes = (values[k] for k in args[2:])
                require(entries == bytes(24) and opcodes == (struct.pack("<Q", 1) + b"\xe8") * 3,
                        "unexpected entry relocations")
                binding = read_adapter_binding(packer, adapter, calls=3)
                verify_adapter(binary, code, binding, entries=(0, 0, 0))
                self.products["entry.image"] = binary
                break
            elif op == 11:
                value = self.imported_value(payload.decode("ascii"))
            elif op == 12:
                value = payload
            elif op == 13:
                value = sha256(values[args[0]]).digest()
            elif op == 16:
                value = b"".join(values[h] for h in args)
            elif op == 17:
                value = struct.pack("<Q", len(values[args[0]]))
            elif op in (20, 21):
                key = payload.decode("ascii")
                require(key not in self.products and name != "entry", "unexpected or duplicate product")
                value = values[args[0]]
                if op == 20 and args[2]:
                    require(sha256(value).digest() == values[args[2]], "published digest differs")
                self.products[key] = value
                produced.append(key if op == 20 else "@" + key)
            elif op == 22:
                for h in args:
                    del values[h]
                    metadata.pop(h, None)
            else:
                raise ValueError("unsupported historical operation")
            if identity:
                require(identity not in values and value is not None, "reused node")
                values[identity] = value
        require(produced == ([] if name == "entry" else recipe.published), "changed product order")
        self.stages[name] = dict(recipe_sha256=digest(raw), nodes=i + 1, recipe_nodes=len(recipe.nodes),
                                 products=len(produced), calls=n.calls - calls, seconds=time.monotonic() - started)
        with (n.out / "stages.jsonl").open("a") as stream:
            stream.write(json.dumps({"stage": name, **self.stages[name]}, sort_keys=True) + "\n")


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    started = time.monotonic()
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("archive", "current", "builder", "current-compiler", "cold-observation", "subject-observation",
                "ordinary", "closure", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    out = args.output
    require(out.is_absolute() and not out.exists() and out.resolve() == out and
            not any(out.is_relative_to(p) for p in (args.archive, args.current, args.ordinary, args.closure)),
            "new private output required")
    fixture = inventory["check"](args)
    closure["observation"](args)
    subject = observe_subject(args)
    sys.path.insert(0, str(args.archive))
    from tools.generate_hia_worker_install_recipes import recipes
    from tools.build_hia_json_preflight import current_sources
    n = closure["Native"](args)
    r = Replay(n, args, closure["contract"](fixture), subject)
    generated = recipes(args.archive / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", protocol="03")
    for name in (*STAGES, "entry"):
        r.stage(name, generated[name])
    require(r.imported == r.allowed and r.installed <= set(r.products), "unverified role or helper")
    pins = r.products["worker-identity-pins.bin"]
    identity = {field: pins[i * 32:i * 32 + 32].hex() for i, field in enumerate(FIELDS)}
    require(len(pins) == 128 and identity == subject["identity"] and
            digest(r.products["worker.json"]) == identity["native_helpers_sha256"], "Worker identity differs")
    rows = {}
    for name in ("worker.json", "evaluate-full-worker-capsule.bin", "evaluate-full-worker.json", "entry.image"):
        data = r.products[name]
        rows[name] = dict(bytes=len(data), sha256=digest(data))
        path = out / name
        with path.open("xb") as stream:
            stream.write(data)
        path.chmod(0o400)
        require(ordinary(path, 16 << 20) == data, "readback differs")
    require(rows["entry.image"] == subject["entry"], "historical entry was not reproduced")
    require(current_sources() == n.pins and inventory["check"](args) == fixture and
            observe_subject(args) == subject, "source inputs changed")
    closure["observation"](args)
    result = dict(schema="hepta.audit.protocol03-profile-replay.v1", archive=inventory["ARCHIVE"],
                  current=inventory["CURRENT"], historical_cold_observation=closure["COLD_RECORD"],
                  historical_install_observation=SUBJECT_RECORD, previous_package_digest=subject["collection"]["sha256"],
                  previously_measured_digests_only=["cold", "HIASET01"], source_pins=len(n.pins),
                  stages=r.stages, native_calls=n.calls, elapsed_seconds=time.monotonic() - started,
                  request_counts=r.requests, program_and_manifest_checks=len(r.installed),
                  profile_roles=len(r.profile), capsule_roles=len(r.capsule), recomputed_identity=identity,
                  sealed_discovery=r.sealed, files=rows, native_installer_executed=False, original_worker_executed=False, activated=False)
    with (out / "report.json").open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
