#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Input custody and mechanical build support for the new release leaf gate."""
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys

TESTS = "tests/hia_native/public_process_observation/"
PREFIX = "authoring/public_process_v1/"
ORIGINAL_PINS = {
    "build_controller_startup.py": "d4f9d4d069748867a8676ef1e5417455539ba1a94979250906af3581b851d268",
    "qualify_controller_release.py": "30c1e13799b1c26876cf9e7d2597048ea3c2deb91ac70f0679b8827cac88f51c",
    "qualify_observation_prepare.py": "820443a32d80cdbf80f2f104586091ca52e531c5d8b67afefedb0e45487be5f2",
    "qualify_startup_carrier.py": "a40b00e6fa0f29eb440485a489be96bc0435bbe1f66f3885b57d19b506824030",
    "qualify_controller_startup.py": "320f47aa73d00ec89ac024fb23c887f15cdfb4202e41b8cacedc28a3d714d92b",
    "qualify_controller_role_file.py": "adb7e8814ca855013bfdc15f6b8df0c7610911e22e5705a658499d532f312c33",
    "qualify_admission.py": "6d9b76e50fb9ea7bb5157f68cc34af0c596821c8651d3e177a9d85da1ec3940f",
    "qualify_capture.py": "1162cde56bd69a5c549b35c259acc20b56d66bb14f15be87ee3aaff36c560188",
    "qualify_native_wire.py": "6b2c455306d6121358ac17d2246ce84297c75cafd9868a9cd71006c54adc6ac5",
    "qualify_binding.py": "6ec2f84404b56bc3795bcee5dc0d9dc4871d2f3c8884488927106c3625446126",
    "finish_support.py": "7d4c0bfae6d7ab4f4e458d415887bba384b8cc22dfe0ed011c4b29800a20ee4a",
}
METADATA_PINS = {
    "statx_metadata_native_bridge.S": "05bc2608466ac86c3ca547240eeaedc213f28d3c5a0d29270cedf49faf929f5e",
    "statx_availability_native_bridge.S": "c35da90361e0658f5a53959f0b4aeea03d4a3a8770e10b75afd8e490f46bab1a",
    "statx_metadata_native_bridge.h": "652088355210fe44b45a547513a37c7f134badd2e12643c092b4368b16407b53",
}
STAGE_PINS = {
    "hia-job-cancel": (603763, "338c9ffa1f0bf68bba11c3312f9cfe60a355e117dda7e5166afdfaed22686f4f"),
    "hia-job-launch": (600557, "b17454f57893e5dcfada68309251dc95c9c69b1e3d58195231a0652d1aafd86b"),
    "hia-job-receipt": (187327, "8e1a74c42f54ebe24dbddc4476e33eb4a11b7e178899142ff1c86754ea4c24d2"),
    "hia-job-submit": (858294, "ef58dcbcc54e9830e30f1244cf829f7f5e1cc543e50cbdfb054540c1507927ec"),
    "hia-job-supervisor": (443564, "2a5a14a31ada0092ea57030c7605b11541d43ac9facbf88fcb295edc44ae1126"),
    "hia-worker-prepare": (396305, "f06e77cc0afb83436a019bcc45254f35e860e5bd1f327f3494ad8435722aa475"),
}

def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")

class Guard:
    def __init__(self):
        self.files = {}; self.raw = self.files; self.modes = {}; self.missing = set()
    def capture(self, path, expected=None):
        path = Path(path).absolute(); before = path.lstat()
        assert stat.S_ISREG(before.st_mode), str(path)
        raw = path.read_bytes(); after = path.lstat()
        fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        assert tuple(getattr(before, k) for k in fields) == tuple(getattr(after, k) for k in fields), str(path)
        if expected is not None:
            assert pin(raw) == expected, (str(path), pin(raw), expected)
        if path in self.files:
            assert self.files[path] == raw and self.modes[path] == stat.S_IMODE(before.st_mode), str(path)
        assert path not in self.missing
        self.files[path] = raw; self.modes[path] = stat.S_IMODE(before.st_mode)
        return raw
    def absent(self, path):
        path = Path(path).absolute(); assert not os.path.lexists(path), str(path)
        self.missing.add(path)
    def recheck(self):
        for path in tuple(self.files): self.capture(path)
        for path in self.missing: assert not os.path.lexists(path), str(path)
    def identities(self):
        return {str(p): dict(**pin(raw), mode=self.modes[p]) for p, raw in self.files.items()}

def import_closure(runtime, initial, guard):
    """Capture all local static imports before any original Python execution."""
    roots = (runtime / TESTS, runtime / "scripts", runtime)
    pending = list(initial); seen = set()
    while pending:
        path = pending.pop().resolve(strict=True)
        if path in seen: continue
        seen.add(path); raw = guard.capture(path)
        if path.name in ORIGINAL_PINS:
            assert pin(raw)["sha256"] == ORIGINAL_PINS[path.name], path
        tree = ast.parse(raw, filename=str(path))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import): names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    parent = path.parent
                    for _ in range(node.level - 1): parent = parent.parent
                    for name in ([node.module] if node.module else []) + [a.name for a in node.names]:
                        p = parent / name.replace(".", "/")
                        for candidate in (p.with_suffix(".py"), p / "__init__.py"):
                            if candidate.is_file(): pending.append(candidate)
                    continue
                if node.module:
                    names = [node.module, *(node.module + "." + a.name for a in node.names)]
            for name in names:
                for root in roots:
                    parts = name.split(".")
                    for count in range(1, len(parts) + 1):
                        p = root.joinpath(*parts[:count])
                        for candidate in (p.with_suffix(".py"), p / "__init__.py"):
                            if candidate.is_file(): pending.append(candidate)
    guard.capture(runtime / "scripts/hia_native_loader.py")
    return sorted(map(str, seen))

def check_loaded(runtime, guard):
    actual = []
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if not name: continue
        path = Path(name).resolve()
        if path.is_relative_to(runtime) and path.suffix == ".py":
            assert path in guard.files, ("unbound executed local import", str(path))
            actual.append(str(path))
    return sorted(set(actual))

def component_sources(args):
    p = args.runtime / PREFIX / "staged"
    result = {
        "controller_startup": p / "public_process_controller_startup_v1.hepta",
        "controller_manifest": p / "public_process_controller_manifest_v1.hepta",
        "controller_manifest_error": p / "public_process_controller_manifest_error_v1.hepta",
        "controller_role": p / "public_process_controller_role_file_v1.hepta",
        "sha256": args.hepta / "examples/hia_bootstrap/sha256.hepta",
        "controller_release": p / "public_process_controller_release_v1.hepta",
        "capture": p / "public_process_observation_capture_v1.hepta",
        "admission": p / "public_process_observation_admission_v1.hepta",
        "errno": args.runtime / "native/public_process_original_errno_v1.hepta",
        "observation_prepare": p / "public_process_observation_prepare_v1.hepta",
        "native_wire": p / "public_process_observation_native_wire_v1.hepta",
    }
    for name in ("job_entry", "job_entry_packer", "sha256_stream", "job_observation",
                 "job_observation_packer", "job_observation_json"):
        result[name] = args.hepta / ("examples/hia_bootstrap/" + name + ".hepta")
    assert len(result) == 17
    return result

def member(root, relative):
    assert isinstance(relative, str) and not Path(relative).is_absolute(), relative
    value = (root / relative).resolve(strict=True); value.relative_to(root)
    return value

def exact_projection(original, changes):
    text = original.decode(); current = text
    for before, after in changes:
        assert current.count(before) == 1, (before, current.count(before))
        current = current.replace(before, after)
    check = current
    for before, after in reversed(changes):
        assert check.count(after) == 1, after
        check = check.replace(after, before)
    assert check == text
    return current, dict(original=pin(original), derived=pin(current.encode()), changes=changes,
        complete_original_inverse_exact=True, original_cases_assertions_and_timeouts_unchanged=True)

def capture_construction(args, guard, compiler=None):
    receipt = json.loads(guard.capture(args.build / "CONSTRUCTION.json"))
    assert receipt["status"] == "PASS" and receipt["public_route_qualified"] is False
    authority = json.loads(guard.capture(args.build / "COMPILER_ADMISSION.json", receipt["compiler_admission"]))
    raw_profile = guard.capture(args.runtime / "native/public_hia_service_compiler.json")
    assert pin(raw_profile)["sha256"] == authority["profile"]["sha256"]
    profile = json.loads(raw_profile)
    assert authority["original_complete_admission_executed"] is True
    assert authority["source_identity"]["commit"] == profile["source_commit"]
    assert authority["source_identity"]["tree"] == profile["source_tree"]
    assert authority["compiler"] == profile["compiler"]
    if compiler is not None:
        for key in ("source_identity", "source_inputs", "profile", "cold_receipt", "compiler",
                    "original_complete_admission_executed", "original_physical_phase_readback", "cold_limits"):
            assert authority[key] == compiler.authority[key], key
    sources = component_sources(args)
    assert set(receipt["components"]) == set(sources)
    for name, row in receipt["components"].items():
        guard.capture(sources[name], row["source"])
        path = member(args.build, row["manifest"])
        metadata = json.loads(guard.capture(path, row["manifest_identity"]))
        guard.capture(member(path.parent, metadata["source"]), row["source"])
        guard.capture(member(path.parent, metadata["image"]), row["image_identity"])
        assert metadata["source_sha256"] == row["source"]["sha256"]
        assert metadata["image_sha256"] == row["image_identity"]["sha256"]
        assert metadata["compiler_commit"] == profile["source_commit"]
        assert metadata["compiler_sha256"] == profile["compiler"]["sha256"]
        build = json.loads(guard.capture(path.parent / "build.json"))
        dep = build["compiler_dependency"]
        assert dep["admission"] == receipt["compiler_admission"]
        assert dep["commit"] == profile["source_commit"] and dep["tree"] == profile["source_tree"]
    observers = args.build / "native-observers"
    packed = json.loads(guard.capture(observers / "CONSTRUCTION.json"))
    assert packed["status"] == "PASS" and packed["actual_original_native_packers"] is True
    assert packed["construction_sha256"] == pin(guard.files[args.build / "CONSTRUCTION.json"])["sha256"]
    assert set(packed["products"]) == {"hia-job-entry", "hia-job-observation"}
    expected = {
        "hia-job-entry": ("job_entry_packer", ["job_entry", "sha256_stream"], b"HIAJEK01",
            "a8acb7e0c4c86ba85c19b73e85ad80711a59f011d6da705d19af26492f74c3a7"),
        "hia-job-observation": ("job_observation_packer", ["job_observation", "job_observation_json"], b"HIAJOK01",
            "8b9ac5cad1252078f30101a3cab422779814d3a6e407bacdff609d6307212cef"),
    }
    for name, row in packed["products"].items():
        raw = guard.capture(observers / name, {key: row[key] for key in ("bytes", "sha256")})
        packer, names, magic, wanted = expected[name]
        assert row["packer"] == packer and row["policy_sources"] == names and pin(raw)["sha256"] == wanted
        spans = []
        for role in names:
            manifest = member(args.build, receipt["components"][role]["manifest"])
            meta = json.loads(guard.files[manifest])
            spans.append(guard.files[member(manifest.parent, meta["image"])])
        request = struct.pack("<8s2Q", magic, *map(len, spans)) + b"".join(spans)
        assert pin(request)["sha256"] == row["request_sha256"]
    return receipt, authority, packed

class Build:
    def __init__(self, output, guard):
        self.output = output; self.guard = guard; self.rows = []; self.tools = {}
        for name in ("as", "cc", "ld", "nm", "readelf"):
            value = shutil.which(name); assert value, name
            path = Path(value).resolve(strict=True); guard.capture(path); self.tools[name] = path
    def run(self, label, argv):
        argv = list(map(str, argv)); done = subprocess.run(argv, capture_output=True, timeout=30)
        row = dict(label=label, argv=argv, returncode=done.returncode)
        for key in ("stdout", "stderr"):
            path = self.output / (label + "." + key); path.write_bytes(getattr(done, key)); self.guard.capture(path)
            row[key] = dict(path=str(path), **pin(self.guard.files[path]))
        self.rows.append(row); assert done.returncode == 0, (label, done.stderr.decode(errors="replace"))
        return done.stdout

def production(args, guard, build):
    objects = []
    for name, source in (
        ("release", args.source / "controller_release_native_bridge.S"),
        ("prepare", args.source / "observation_prepare_native_bridge.S"),
        ("capture", args.source / "observation_capture_native_bridge.S"),
        ("metadata", args.metadata_source / "statx_metadata_native_bridge.S"),
        ("availability", args.metadata_source / "statx_availability_native_bridge.S"),
    ):
        path = args.output / (name + ".o")
        build.run("assemble-" + name, [build.tools["as"], "--64", "-o", path, source]); guard.capture(path); objects.append(path)
    elf = args.output / "release-prepare-native-production.elf"
    build.run("production-link", [build.tools["ld"], "-nostdlib", "-static", "--no-dynamic-linker", "-z", "noexecstack",
        "-e", "runtime_observation_prepare_text", "-Ttext=0x100000", "-o", elf, *objects])
    raw = guard.capture(elf)
    headers = build.run("production-headers", [build.tools["readelf"], "-lW", elf])
    relocs = build.run("production-relocations", [build.tools["readelf"], "-rW", elf])
    dynamic = build.run("production-dynamic", [build.tools["readelf"], "-dW", elf])
    assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
    assert b"There are no relocations" in relocs and b"There is no dynamic section" in dynamic
    offset = struct.unpack_from("<Q", raw, 40)[0]; size, count, names = struct.unpack_from("<HHH", raw, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + i * size) for i in range(count)]
    strings = raw[sections[names][4]: sections[names][4] + sections[names][5]]
    allocated = [(strings[s[0]:].split(b"\0", 1)[0].decode(), s[2], s[5]) for s in sections if s[2] & 2 and s[5]]
    assert len(allocated) == 1 and allocated[0][:2] == (".text", 6), allocated
    return dict(path=str(elf), identity=pin(raw), allocated=allocated,
        no_interpreter_no_dynamic_dependencies_no_relocations_no_static_writable_storage=True)
