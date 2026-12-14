#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile and compare retained/new HIA routing with explicit private controls.

Seven images are compiled by the complete admitted current cold compiler. The
two frontend probes replace only the entry function, with a whole-source
inverse, to invoke the original four routing functions. Body replies and
private workspaces below are test fixtures, not an installed observation owner.
"""
import argparse
import ast
import copy
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time
import traceback
from types import ModuleType

INVALID = 0xFFFFFFFF
SHORT = 0xFFFFFFFE
RESOURCE = 0xFFFFFFFC
CANCELLED = 0xFFFFFFF7
CALL = 0xFFFFFFF0
GROW = 0xFFFFFFD0
DELIVER = 0xFFFFFFCD
MAXIMUM = (1 << 64) - 1
ROOT_INPUTS = (
    "native/public_process_list_frontend.hepta",
    "native/public_process_list_frontend_composition.json",
    "native/public_service_frontend.hepta",
    "native/public_service_frontend_composition.json",
    "native/extract_gateway.hepta", "native/extract_gateway_composition.json",
    "authoring/public_publication_v1/source_support.py",
    "authoring/public_service_status_v1/retained_frontend/public_hia_worker_frontend_v1.pseudo",
    "authoring/public_service_status_v1/retained_frontend/constants.json",
    "scripts/public_hia_service_compiler.py", "native/public_hia_service_compiler.json",
    "scripts/hia_native_loader.py",
    "tests/hia_native/public_process_observation/qualify_controller_startup.py",
    "src/mcp/server.rs",
    "native/text_result_constructor.hepta",
    "native/text_result_constructor.composition.json",
    "native/text_result_constructor_abi.md",
    "scripts/public_constructor_frontend.pseudo",
)
SOURCE_INPUTS = ("author_observation_frontend.py", "author_observation_gateway.py",
                 "observation_gateway.pseudo", "observation_frontend_test_entry.pseudo",
                 "qualify_observation_routing_native.py")
LOADER_READER_SHA = "320f47aa73d00ec89ac024fb23c887f15cdfb4202e41b8cacedc28a3d714d92b"
CONSTRUCTOR_SOURCES = {
    "native/text_result_constructor.hepta": (30139, "785315acd60821313e4683df67e0b83c59c572d798ad3849efaa3108a9e36d58"),
    "native/text_result_constructor.composition.json": (4354, "376cba3379cb08156a7d0f4bef766a934fabd34e31597429d332ad3c1a29cbc2"),
    "native/text_result_constructor_abi.md": (3222, "9082876d4db71d1c54ec0e00fecefbf10cae1faa07a31c9c5a4dff92b064151c"),
    "scripts/public_constructor_frontend.pseudo": (2669, "34e59bcd4bf73b0619872411a21dfe8f67b63e176cfb61335105b10a34ff52eb"),
}


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write_json(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def word(value):
    assert len(value) == 8
    return int.from_bytes(value.encode(), "little")


def get(raw, at):
    assert 0 <= at <= len(raw) - 8, (len(raw), at)
    return struct.unpack_from("<Q", raw, at)[0]


def put(raw, at, value):
    struct.pack_into("<Q", raw, at, value)


class Guard:
    def __init__(self):
        self.raw = {}
        self.trees = {}

    def capture(self, path, expected=None):
        path = Path(path).absolute()
        before = path.lstat()
        assert path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode), str(path)
        raw = path.read_bytes()
        after = path.lstat()
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        assert all(getattr(before, key) == getattr(after, key) for key in fields), str(path)
        item = (raw, stat.S_IMODE(before.st_mode))
        if expected is not None:
            assert pin(raw) == expected, (str(path), pin(raw), expected)
        assert path not in self.raw or self.raw[path] == item, ("changed input", str(path))
        self.raw[path] = item
        return raw

    def recheck(self):
        for path, expected in tuple(self.raw.items()):
            assert self.capture(path) == expected[0]
        for root, expected in self.trees.items():
            assert {str(p.relative_to(root)) for p in root.rglob("*") if not p.is_dir()} == expected

    def tree(self, root):
        root = Path(root).resolve(strict=True)
        names = set()
        for path in root.rglob("*"):
            assert not path.is_symlink(), str(path)
            if path.is_file():
                self.capture(path)
                names.add(str(path.relative_to(root)))
            else:
                assert path.is_dir(), str(path)
        assert root not in self.trees or self.trees[root] == names
        self.trees[root] = names

    def identities(self):
        return {str(p): {**pin(raw), "mode": mode} for p, (raw, mode) in sorted(self.raw.items())}


def module_from(name, path, raw):
    module = ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def run_command(out, label, argv, guard, commands, timeout):
    argv = [str(part) for part in argv]
    before = time.monotonic()
    process = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=timeout, check=False)
    row = dict(label=label, argv=argv, returncode=process.returncode, timeout_seconds=timeout,
               elapsed_seconds=time.monotonic() - before)
    for stream, raw in (("stdout", process.stdout), ("stderr", process.stderr)):
        path = out / (label + "." + stream)
        path.write_bytes(raw)
        row[stream] = dict(path=str(path), **pin(guard.capture(path)))
    commands.append(row)
    assert process.returncode == 0, (label, process.stderr.decode(errors="replace"))


def make_probe(api, support, raw, composition, pseudo, module):
    before = api[3](raw).as_dict()
    generated, _, proof = support.compile_delta(api, raw, composition["aliases"], pseudo, {}, module)
    assert proof["generated_functions"] == [composition["aliases"]["entry"]]
    after = api[3](generated).as_dict()
    restored = copy.deepcopy(after)
    restored["module"] = before["module"]
    assert len(restored["functions"]) == len(before["functions"])
    restored["functions"][0] = copy.deepcopy(before["functions"][0])
    assert api[4](restored).encode() == raw
    proof.update(test_only=True, only_entry_replaced=True, entire_original_inverse_exact=True,
                 original_source=pin(raw), exact_original_entry=pin(support.CANON(before["functions"][0])))
    return generated, proof


def original_loader(raw):
    assert pin(raw)["sha256"] == LOADER_READER_SHA
    text = raw.decode()
    tree = ast.parse(text)
    selected = []
    for name in ("LOADER_PIN", "load_images"):
        nodes = [node for node in tree.body if
                 isinstance(node, ast.FunctionDef) and node.name == name
                 or isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)]
        assert len(nodes) == 1, name
        selected.append(ast.get_source_segment(text, nodes[0]))
    source = "\n\n".join(selected) + "\n"
    module = ModuleType("observation_routing_original_loader")
    module.__dict__.update(json=json, ModuleType=ModuleType, sha=lambda data: hashlib.sha256(data).hexdigest())
    exec(compile(source, "<exact-original-load-images>", "exec"), module.__dict__)
    return module, pin(source.encode())


def construct(args, out, guard, commands):
    root = {name: guard.capture(args.runtime / name) for name in ROOT_INPUTS}
    for name, (size, digest) in CONSTRUCTOR_SOURCES.items():
        assert pin(root[name]) == dict(bytes=size, sha256=digest), name
    sources = {name: guard.capture(args.source / name) for name in SOURCE_INPUTS}
    assert Path(__file__).read_bytes() == sources[Path(__file__).name]
    # Isolated normal authors reproduce the frozen staged files without relying
    # on this process's imported compiler modules or mutating a loader constant.
    stages = {}
    for role, reference, names in (
            ("frontend", args.frontend, ("public_process_observation_frontend_v1.hepta",
                "public_process_observation_frontend_v1_composition.json", "public_process_observation_frontend_v1.pseudo")),
            ("gateway", args.gateway, ("public_process_observation_gateway_v1.hepta",
                "public_process_observation_gateway_v1_composition.json"))):
        assert {p.name for p in reference.iterdir()} == set(names)
        expected = {name: guard.capture(reference / name) for name in names}
        generated = out / ("regenerated-" + role)
        run_command(out, "author-" + role, [sys.executable, "-I", "-B",
            args.source / ("author_observation_" + role + ".py"), "--runtime", args.runtime,
            "--hepta", args.hepta, "--output", generated], guard, commands, 180)
        assert {p.name for p in generated.iterdir()} == set(names)
        for name in names:
            assert guard.capture(generated / name) == expected[name]
            stages[name] = expected[name]
    compiler_path = args.runtime / "scripts/public_hia_service_compiler.py"
    compiler_module = module_from("observation_routing_cold", compiler_path, root["scripts/public_hia_service_compiler.py"])
    compiler = compiler_module.CurrentServiceCompiler(args.runtime, args.hepta, args.cold, out)
    guard.capture(out / "COMPILER_ADMISSION.json")
    support_path = args.runtime / "authoring/public_publication_v1/source_support.py"
    support = module_from("observation_routing_author_support", support_path, root["authoring/public_publication_v1/source_support.py"])
    api = support.tools(args.hepta)
    pseudo = sources["observation_frontend_test_entry.pseudo"].decode()
    probe_paths, probe_proofs = {}, {}
    for role, raw, composition in (
            ("original", root["native/public_process_list_frontend.hepta"],
                json.loads(root["native/public_process_list_frontend_composition.json"])),
            ("current", stages["public_process_observation_frontend_v1.hepta"],
                json.loads(stages["public_process_observation_frontend_v1_composition.json"]))):
        probe, proof = make_probe(api, support, raw, composition, pseudo, "runtime_observation_frontend_probe_" + role)
        path = out / ("frontend-probe-" + role + ".hepta")
        path.write_bytes(probe)
        guard.capture(path)
        probe_paths[role], probe_proofs[role] = path, proof
    source_paths = {
        "frontend-original": args.runtime / "native/public_process_list_frontend.hepta",
        "frontend-current": out / "regenerated-frontend/public_process_observation_frontend_v1.hepta",
        "gateway-original": args.runtime / "native/extract_gateway.hepta",
        "gateway-current": out / "regenerated-gateway/public_process_observation_gateway_v1.hepta",
        "frontend-probe-original": probe_paths["original"],
        "frontend-probe-current": probe_paths["current"],
        "text-constructor": args.runtime / "native/text_result_constructor.hepta",
    }
    components = {}
    for name, path in source_paths.items():
        raw = guard.capture(path)
        manifest = compiler.compile("observation-routing-" + name, path)
        manifest_raw = guard.capture(manifest)
        metadata = json.loads(manifest_raw)
        assert metadata["source_sha256"] == pin(raw)["sha256"]
        assert guard.capture(manifest.parent / metadata["source"]) == raw
        image = guard.capture(manifest.parent / metadata["image"])
        assert pin(image)["sha256"] == metadata["image_sha256"]
        build = json.loads(guard.capture(manifest.parent / "build.json"))
        assert build["compiler_dependency"] == compiler.identity
        guard.tree(manifest.parent)
        components[name] = dict(source_path=str(path), source=pin(raw),
            manifest=str(manifest.relative_to(out)), manifest_identity=pin(manifest_raw), image_identity=pin(image))
        print(json.dumps(dict(compiled=name, image_bytes=len(image))), flush=True)
    compiler._recheck()
    guard.recheck()
    construction = dict(schema="hepta.runtime.observation-routing-native-construction.v1", status="PASS",
                        public_route_qualified=False, compiler_admission=pin(guard.capture(out / "COMPILER_ADMISSION.json")),
                        components=components, source_inputs={name: pin(raw) for name, raw in root.items()},
                        qualification_sources={name: pin(raw) for name, raw in sources.items()},
                        frontend_probe_projections=probe_proofs, author_regeneration_exact=True)
    write_json(out / "CONSTRUCTION.json", construction)
    guard.capture(out / "CONSTRUCTION.json")
    reader, selected = original_loader(root["tests/hia_native/public_process_observation/qualify_controller_startup.py"])
    images = reader.load_images(args.runtime, out)
    for name, image in images.items():
        assert pin(ctypes.string_at(image._address, image._size)) == components[name]["image_identity"]
    return compiler, images, construction, selected, root


class Suite:
    def __init__(self, images, out, guard):
        self.images, self.out, self.guard = images, out, guard
        self.calls, self.rows = [], []
        (out / "observations").mkdir()

    def call(self, label, image, wire, output, work):
        wire, before = bytes(wire), bytes(work)
        assert len(wire) <= self.images[image].metadata["input_capacity"]
        assert output <= self.images[image].metadata["output_capacity"]
        assert len(before) <= self.images[image].metadata["workspace_capacity"]
        memory = []
        for raw, left, right in ((wire, 0x91, 0x92), (b"\xa5" * output, 0x93, 0x94), (before, 0x95, 0x96)):
            block = ctypes.create_string_buffer(bytes([left]) * 64 + raw + bytes([right]) * 64,
                                               len(raw) + 128)
            memory.append((block, len(raw), left, right))
        source, result, workspace = [ctypes.addressof(item[0]) + 64 for item in memory]
        code = self.images[image]._entry(source, len(wire), result, output, workspace, len(before))
        for block, size, left, right in memory:
            assert block.raw[:64] == bytes([left]) * 64 and block.raw[64 + size:] == bytes([right]) * 64, label
        assert ctypes.string_at(source, len(wire)) == wire, label
        returned = ctypes.string_at(result, output)
        after = ctypes.string_at(workspace, len(before))
        data = b"OBSCASE1" + struct.pack("<5Q", code, len(wire), len(before), len(returned), len(after))
        data += wire + before + returned + after
        path = self.out / "observations" / ("%05d.bin" % len(self.calls))
        path.write_bytes(data)
        self.guard.capture(path)
        row = dict(label=label, image=image, result_u64=code, evidence=str(path), evidence_identity=pin(data),
                   input=pin(wire), workspace_before=pin(before), output=pin(returned), workspace_after=pin(after),
                   complete_borrowed_buffers_guarded=True)
        self.calls.append(row)
        return code, returned, bytearray(after)

    def record(self, group, label, **values):
        self.rows.append(dict(group=group, label=label, **values))


def gateway_wire(kind=1, args=b"{}", metadata=b"", present=None, original=False):
    magic = ("HEXWGQ02", "HEXWGQ03") if original else ("PJRWGQ01", "PJSWGQ01")
    if present is None:
        present = int(bool(metadata))
    return struct.pack("<6Q", word(magic[kind - 1]), 1, len(args), present, len(metadata), 0) + args + metadata


def growth(suite, label, image, wire, output, work, code=None, last=None):
    for count in range(20):
        if code is None:
            code, last, work = suite.call(label + "-step-" + str(count), image, wire, output, work)
        if code != GROW:
            return code, last, work, output
        assert last[:8] == b"HGRWS002" and get(last, 24) == 0
        kind, need = get(last, 8), get(last, 16)
        assert kind in (1, 2) and need > (len(work) if kind == 1 else output), (label, kind, need)
        if kind == 1:
            work.extend(b"\0" * (need - len(work)))
        else:
            output = need
        code = None
    raise AssertionError(("unbounded continuation", label))


def start_gateway(suite, label, kind=1, args=b"{}", metadata=b"", present=None,
                  original=False, output=4096, workspace=65536):
    image = "gateway-original" if original else "gateway-current"
    wire = gateway_wire(kind, args, metadata, present, original)
    code, result, work, output = growth(suite, label, image, wire, output, bytearray(workspace))
    assert code == CALL, (label, code)
    assert get(work, 256) == word("HEXWGA01" if original else "PJOWGA01")
    assert get(work, 272) == 0 and get(work, 280) == 0 and get(work, 264) == get(work, 16)
    at, size = get(work, 288), get(work, 296)
    if not original:
        assert work[at:at + size] == struct.pack("<4Q", word("PJOWQ001"), kind, len(args), 0) + args
    return image, wire, output, work


def acknowledge(work, code, payload=b"", extent=None):
    work = bytearray(work)
    at, capacity = get(work, 304), get(work, 312)
    assert len(payload) <= capacity
    work[at:at + len(payload)] = payload
    put(work, 320, get(work, 264))
    put(work, 328, code)
    put(work, 352, len(payload) if extent is None else extent)
    return work


def body_reply(status, payload=b""):
    return struct.pack("<4Q", word("PJOWR001"), status, 0, len(payload)) + payload


def complete_gateway(suite, label, kind, status, payload, *, args=b"{}", metadata=b"", output=4096, workspace=65536):
    image, wire, output, work = start_gateway(suite, label, kind, args, metadata,
                                            output=output, workspace=workspace)
    token = get(work, 264)
    reply = body_reply(status, payload)
    deliveries = 0
    if len(reply) > get(work, 312):
        work = acknowledge(work, DELIVER, extent=len(reply))
        code, result, work, output = growth(suite, label + "-delivery", image, wire, output, work)
        assert code == CALL and get(work, 264) == token and get(work, 280) == 1
        assert get(work, 16) == token and get(work, 272) == 0
        deliveries += 1
    work = acknowledge(work, 32, reply)
    code, result, work, output = growth(suite, label + "-finish", image, wire, output, work)
    if status == 3:
        assert not payload and code == CANCELLED and result == b"\xa5" * output
    else:
        expected = struct.pack("<4Q", word("HRCFGM01"), status, 0, len(payload)) + payload
        assert code == 32 and result[:len(expected)] == expected
        assert result[len(expected):] == b"\xa5" * (output - len(expected))
    assert get(work, 8) == 0
    return code, result, work, deliveries


def original_finish(suite, label, status, payload, kind=1, output=4096):
    image, wire, output, work = start_gateway(suite, label, kind, original=True, output=output)
    # The explicit private fixture enters the original retained phase99.
    # No old business/body result is synthesized into a public qualification.
    at = 60000
    assert at + len(payload) <= len(work)
    work[at:at + len(payload)] = payload
    for offset, value in ((8, 99), (176, status), (184, at), (192, len(payload))):
        put(work, offset, value)
    return growth(suite, label + "-finish", image, wire, output, work)


def gateway_controls(suite):
    for kind in (1, 2):
        for label, raw, change in (
                ("short-input", b"X" * 47, None), ("bad-magic", None, (0, 0)),
                ("bad-version", None, (8, 2)), ("bad-present", None, (24, 2)),
                ("bad-reserved", None, (40, 1)), ("args-overflow", None, (16, MAXIMUM)),
                ("metadata-overflow", None, (32, MAXIMUM)), ("present-zero-with-tail", b"{}x", "tail")):
            values = []
            for original in (True, False):
                wire = bytearray(gateway_wire(kind, original=original))
                if raw is not None:
                    if change == "tail":
                        wire = bytearray(gateway_wire(kind, b"{}", b"x", 0, original))
                    else:
                        wire = bytearray(raw)
                elif change:
                    put(wire, *change)
                values.append(suite.call(label + str(kind), "gateway-original" if original else "gateway-current",
                                         wire, 64, bytearray(4096)))
            assert values[0] == values[1] and values[0][0] == INVALID, label
            suite.record("gateway-original-admission", label + str(kind), complete_raw_equal=True)
        for capacity in (0, 1, 31):
            values = [suite.call("output-short", "gateway-original" if old else "gateway-current",
                                 gateway_wire(kind, original=old), capacity, bytearray(4096)) for old in (True, False)]
            assert values[0] == values[1] and values[0][0] == SHORT
            suite.record("gateway-original-admission", "output-short-%d-%d" % (kind, capacity), complete_raw_equal=True)
        for capacity in (0, 1, 4095):
            values = [suite.call("workspace-short", "gateway-original" if old else "gateway-current",
                                 gateway_wire(kind, original=old), 32, bytearray(capacity)) for old in (True, False)]
            assert values[0] == values[1] and values[0][0] == GROW and get(values[0][1], 16) == 4096
            suite.record("gateway-original-admission", "workspace-short-%d-%d" % (kind, capacity), complete_raw_equal=True)
        for offset, value in ((256, 0), (264, 0), (272, 1), (280, 2), (288, 0), (296, 0),
                              (304, 0), (312, 0), (320, 0), (336, 1), (344, 1), (360, 1)):
            codes = []
            for old in (True, False):
                image, wire, output, work = start_gateway(suite, "descriptor-base", kind, original=old)
                work = acknowledge(work, 0)
                put(work, offset, value)
                before = bytes(work)
                code, result, after = suite.call("bad-descriptor-" + str(offset), image, wire, output, work)
                assert code == INVALID and result == b"\xa5" * output and bytes(after) == before, (offset, old)
                codes.append(code)
            suite.record("gateway-original-descriptor", "field-%d-%d" % (kind, offset), codes=codes)
        for code in (SHORT, RESOURCE):
            for old in (True, False):
                image, wire, output, work = start_gateway(suite, "resource-base", kind, original=old)
                work = acknowledge(work, code)
                result, raw, after = suite.call("child-resource", image, wire, output, work)
                assert result == RESOURCE and raw == b"\xa5" * output and after == work
            suite.record("gateway-original-resource", str(kind) + "-" + str(code), exact_resource_propagation=True)
        for phase in (2, 3, 4, 9, 10, 11, 100, 102, 111, MAXIMUM):
            image, wire, output, work = start_gateway(suite, "phase-base", kind)
            put(work, 8, phase)
            code, result, _ = suite.call("forbidden-phase", image, wire, output, work)
            assert code == INVALID and result == b"\xa5" * output
            suite.record("gateway-new-phase", "%d-%d" % (kind, phase), rejected=True)
        for status, payload in ((0, b""), (0, b'{\n  "job_id": "x",\n  "name": "\xe4\xb8\xad"\n}'),
                                (1, b"actual runtime error\n"), (2, b"missing field `job_id`"), (3, b"")):
            label = "finish-%d-%d-%d" % (kind, status, len(payload))
            current = complete_gateway(suite, label, kind, status, payload)
            prior = original_finish(suite, "original-" + label, status, payload, kind)
            assert current[:2] == prior[:2]
            suite.record("gateway-original-finish", label, full_result_equal=True, delivery_replays=current[3])
        for payload in (b"x" * 65, b"q" * 15000):
            code, result, work, deliveries = complete_gateway(suite, "retained-delivery", kind, 0, payload,
                                                              output=32, workspace=0)
            assert code == 32 and deliveries == 1 and get(work, 16) == 1
            suite.record("gateway-new-delivery", "%d-%d" % (kind, len(payload)),
                         original_request_count=1, same_token_retained=True, exact_required_growth=True)
        for label, code, frame, extent in (
                ("bad-code-zero", 0, body_reply(0), None), ("bad-code-31", 31, body_reply(0), None),
                ("bad-code-33", 33, body_reply(0), None), ("bad-code-high32", (1 << 32) + 32, body_reply(0), None),
                ("bare-cancel", CANCELLED, b"", None), ("bad-magic", 32, b"x" * 8 + body_reply(0)[8:], None),
                ("bad-status", 32, body_reply(4), None), ("bad-status-high32", 32, body_reply(1 << 32), None),
                ("bad-reserved", 32, struct.pack("<4Q", word("PJOWR001"), 0, 1, 0), None),
                ("bad-length", 32, struct.pack("<4Q", word("PJOWR001"), 0, 0, 1), None),
                ("bad-length-high64", 32, struct.pack("<4Q", word("PJOWR001"), 0, 0, MAXIMUM), None),
                ("detach-payload", 32, body_reply(3, b"x"), None),
                ("extent-over-capacity", 32, body_reply(0), 65)):
            image, wire, output, work = start_gateway(suite, "reply-base", kind)
            work = acknowledge(work, code, frame, extent)
            before = bytes(work)
            code, result, after = suite.call(label, image, wire, output, work)
            assert code == INVALID and result == b"\xa5" * output and bytes(after) == before, label
            suite.record("gateway-new-frame", str(kind) + "-" + label, rejected_without_output=True)
        for count in range(32):
            image, wire, output, work = start_gateway(suite, "truncated-frame-base", kind)
            work = acknowledge(work, 32, body_reply(0)[:count])
            code, result, _ = suite.call("truncated-frame", image, wire, output, work)
            assert code == INVALID and result == b"\xa5" * output
            suite.record("gateway-new-frame", "truncated-%d-%d" % (kind, count), rejected_without_output=True)
        for old in (True, False):
            image = "gateway-original" if old else "gateway-current"
            wire = gateway_wire(kind, original=old)
            code, result, work = suite.call("exact-work-base", image, wire, 32, bytearray(4096))
            assert code == GROW and get(result, 8) == 1
            need = get(result, 16)
            short = work + bytearray(need - 1 - len(work))
            rejected, raw, _ = suite.call("work-one-short", image, wire, 32, short)
            assert rejected == INVALID and raw == b"\xa5" * 32
            full = work + bytearray(need - len(work))
            accepted, _, _, _ = growth(suite, "work-exact", image, wire, 32, full)
            assert accepted == CALL
        suite.record("gateway-original-growth", "workspace-exact-one-short-" + str(kind), both_domains=True)
        image, wire, output, work = start_gateway(suite, "output-growth-base", kind, output=32)
        work = acknowledge(work, 32, body_reply(0, b"123456789"))
        code, result, work = suite.call("output-growth", image, wire, output, work)
        assert code == GROW and get(result, 8) == 2 and get(result, 16) == 41
        rejected, raw, _ = suite.call("output-one-short", image, wire, 40, work)
        assert rejected == INVALID and raw == b"\xa5" * 40
        accepted, raw, after = suite.call("output-exact", image, wire, 41, work)
        assert accepted == 32 and raw == struct.pack("<4Q", word("HRCFGM01"), 0, 0, 9) + b"123456789"
        assert get(after, 16) == 1 and get(after, 8) == 0
        suite.record("gateway-new-growth", "output-exact-one-short-" + str(kind), request_count=1)


def frontend_wire(mode, a=0, b=0, c=0, payload=b""):
    return struct.pack("<4Q", mode, a, b, c) + payload


def frontend_workspace(kind, arguments=b"{}", metadata=b"", reply=b""):
    work = bytearray(65536)
    spans = ((4096, 2048, 0), (6144, 4096, len(reply)), (10240, 256, 256),
             (10496, 2048, len(metadata)), (12544, 2048, len(arguments)),
             (14592, 4096, 0), (18688, 1024, 0), (19712, 8192, 0))
    for index, (at, capacity, size) in enumerate(spans):
        assert size <= capacity
        for field, value in enumerate((at, capacity, size, 0)):
            put(work, 512 + index * 32 + field * 8, value)
    for offset, value in ((8, 6), (48, kind), (96, int(bool(metadata))),
                          (104, len(metadata)), (112, kind), (152, 1), (384, 27904)):
        put(work, offset, value)
    # A private already-decoded numeric request id: the unmodified renderer
    # reads exactly the same original descriptor in both complete sources.
    put(work, 10240 + 40, 3)
    put(work, 10240 + 48, 1)
    work[10240 + 192:10240 + 193] = b"7"
    for at, raw in ((6144, reply), (10496, metadata), (12544, arguments)):
        work[at:at + len(raw)] = raw
    return work


def normalized_selector_state(raw, input_magic=False):
    raw = bytearray(raw)
    for offset in (48, 112):
        put(raw, offset, 0)
    if input_magic:
        put(raw, 272, 0)
        put(raw, get(raw, 288), 0)
    return bytes(raw)


def complete_frontend(suite, label, role, code, frame, work, output=8192):
    image = "frontend-probe-" + role
    result = suite.call(label + "-after-tool", image,
                        frontend_wire(4, code, len(frame)), output, work)
    if result[0] != CALL:
        return result
    _, untouched, work = result
    assert untouched == b"\xa5" * output
    assert get(work, 8) == 11 and get(work, 48) == 10 and get(work, 272) == 10
    assert get(work, 280) == 0 and get(work, 264) == get(work, 16)
    at, size = get(work, 288), get(work, 296)
    request = bytes(work[at:at + size])
    assert request[:8] == b"HRTCRQ01" and get(request, 8) == 1
    assert get(request, 32) == len(request) - 64
    assert request[40:64] == b"\0" * 24
    # This is the complete unmodified text constructor image. No fixture
    # fabricates its escaped text, result discriminator, or isError value.
    returned, reply, _, _ = growth(suite, label + "-original-text-constructor",
                                   "text-constructor", request, 32, bytearray())
    assert returned == 64 and reply[:8] == b"HRTCRS01" and get(reply, 8) == 0
    assert get(reply, 16) == get(request, 16) and get(reply, 24) == get(request, 24)
    assert get(reply, 32) == 64 and reply[48:64] == b"\0" * 16
    extent = 64 + get(reply, 40)
    assert extent <= len(reply) and reply[extent:] == b"\xa5" * (len(reply) - extent)
    at, capacity = get(work, 304), get(work, 312)
    assert extent <= capacity
    work[at:at + extent] = reply[:extent]
    put(work, 512 + 32 + 16, extent)
    value = suite.call(label + "-after-constructor", image,
                       frontend_wire(5, returned, extent), output, work)
    assert value[0] in (64, GROW), (label, value[0])
    return value


def frontend_controls(suite, root):
    names = {name.encode() for name in re.findall(r"\basync\s+fn\s+(\w+)\s*\(", root["src/mcp/server.rs"].decode())}
    assert {b"process_list", b"process_read", b"process_status", b"host_list", b"view"} <= names
    names.update((b"", b"x", b"unknown_tool", b"\xff" * 14, b"A" * 2048))
    for name in (b"process_read", b"process_status"):
        names.update((name[:-1], name + b"x", b"x" + name, name.upper(), name + b"\0"))
        for offset in range(len(name)):
            names.add(name[:offset] + bytes([name[offset] ^ 32]) + name[offset + 1:])
    for name in sorted(names):
        wire = frontend_wire(1, len(name), payload=name)
        values = [suite.call("tool-kind-" + name.hex(), "frontend-probe-" + role,
                             wire, 64, bytearray(4096)) for role in ("original", "current")]
        assert all(value[0] == 8 and value[1][8:] == b"\xa5" * 56 for value in values)
        if name in (b"process_read", b"process_status"):
            expected = 42 if name == b"process_read" else 43
            assert get(values[1][1], 0) == expected
            assert values[0][2] == values[1][2]
            suite.record("frontend-new-selector", name.decode(), original=get(values[0][1], 0), current=expected)
        else:
            assert values[0] == values[1], ("retained tool selector", name)
            suite.record("frontend-original-selectors", name.hex(), complete_raw_equal=True, selector=get(values[0][1], 0))
    for selector in list(range(66)) + [MAXIMUM - 1, MAXIMUM]:
        wire = frontend_wire(2, selector)
        values = [suite.call("request-magic-" + str(selector), "frontend-probe-" + role,
                             wire, 64, bytearray(4096)) for role in ("original", "current")]
        assert values[0][0] == values[1][0] == 8 and values[0][2] == values[1][2]
        if selector in (42, 43):
            assert get(values[1][1], 0) == word("PJRWGQ01" if selector == 42 else "PJSWGQ01")
        else:
            assert values[0] == values[1]
        suite.record("frontend-request-magics", str(selector), original=get(values[0][1], 0), current=get(values[1][1], 0))
    for selector in list(range(15, 34)) + [40, 41]:
        for metadata in (b"", b'{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}'):
            work = frontend_workspace(selector, b'{"job_id":"x"}', metadata)
            wire = frontend_wire(3, c=6)
            values = [suite.call("retained-prepare-" + str(selector), "frontend-probe-" + role,
                                 wire, 4096, work) for role in ("original", "current")]
            assert values[0] == values[1] and values[0][0] == CALL, (selector, values[0][0], values[1][0])
            suite.record("frontend-original-prepare", "%d-%d" % (selector, len(metadata)), complete_raw_equal=True)
    for selector in (42, 43):
        for args in (b"", b"{}", b'{"job_id":"a","offset":0}', b'{"job_id":"\xe4\xb8\xad"}'):
            for metadata in (b"", b'{"progressToken":"q"}'):
                wire = frontend_wire(3, c=6)
                before = suite.call("list-prepare-reference", "frontend-probe-original", wire, 4096,
                                    frontend_workspace(41, args, metadata))
                after = suite.call("observation-prepare-" + str(selector), "frontend-probe-current", wire, 4096,
                                   frontend_workspace(selector, args, metadata))
                assert before[0] == after[0] == CALL and before[1] == after[1]
                assert normalized_selector_state(before[2], True) == normalized_selector_state(after[2], True)
                work = after[2]
                at, size = get(work, 288), get(work, 296)
                expected = gateway_wire(selector - 41, args, metadata)
                assert bytes(work[at:at + size]) == expected and get(work, 272) == selector
                suite.record("frontend-new-prepare", "%d-%d-%d" % (selector, len(args), len(metadata)),
                             whole_retained_list_behavior_equal_after_named_selector_fields=True,
                             exact_48_byte_gateway_request=True, capability_pointer_fields_present=False)
    payloads = ((0, b""), (0, b'{\n  "job_id": "x",\n  "value": 1\n}'),
                (0, b'\x7f\x00"\\\n\xe4\xb8\xad'), (1, b"runtime error\n"), (2, b"missing field `job_id`"))
    for selector in (15, 16, 17, 18, 19, 20, 21, 22, 40, 41):
        for status, payload in payloads:
            frame = struct.pack("<4Q", word("HRCFGM01"), status, 0, len(payload)) + payload
            work = frontend_workspace(selector, reply=frame)
            values = [complete_frontend(suite, "retained-render", role, 32, frame, work)
                      for role in ("original", "current")]
            assert values[0] == values[1] and values[0][0] == 64, (selector, status, values[0][0])
            suite.record("frontend-original-render", "%d-%d-%d" % (selector, status, len(payload)), complete_raw_equal=True)
    for selector in (42, 43):
        for status, payload in payloads + ((3, b""),):
            label = "routed-result-%d-%d-%d" % (selector, status, len(payload))
            code, raw, _, _ = complete_gateway(suite, label, selector - 41, status, payload)
            frame = b"" if status == 3 else raw[:32 + len(payload)]
            old = complete_frontend(suite, "original-list-render", "original", code, frame,
                                    frontend_workspace(41, reply=frame))
            new = complete_frontend(suite, "observation-render", "current", code, frame,
                                    frontend_workspace(selector, reply=frame))
            assert old[:2] == new[:2] and old[0] == 64, (label, old[0], new[0])
            assert normalized_selector_state(old[2]) == normalized_selector_state(new[2])
            assert raw[:8] == b"HRCFGM01" if status != 3 else raw == b"\xa5" * len(raw)
            suite.record("frontend-new-render", label, original_finish_and_public_renderer_full_result_equal=True,
                         typed_error_prefix_retained=status == 2, empty_drop_retained=status == 3)
        for label, frame, code, count in (
                ("bad-magic", b"x" * 32, 32, 32),
                ("bad-reserved", struct.pack("<4Q", word("HRCFGM01"), 0, 1, 0), 32, 32),
                ("bad-status", struct.pack("<4Q", word("HRCFGM01"), 3, 0, 0), 32, 32),
                ("bad-length", struct.pack("<4Q", word("HRCFGM01"), 0, 0, 1), 32, 32),
                ("high32-return", struct.pack("<4Q", word("HRCFGM01"), 0, 0, 0), (1 << 32) + 32, 32),
                ("cancel-with-payload", b"x", CANCELLED, 1),
                ("truncated", b"x" * 31, 32, 31)):
            wire = frontend_wire(4, code, count)
            old = suite.call("old-bad-reply", "frontend-probe-original", wire, 8192,
                             frontend_workspace(41, reply=frame))
            new = suite.call("new-bad-reply", "frontend-probe-current", wire, 8192,
                             frontend_workspace(selector, reply=frame))
            assert old[:2] == new[:2] and new[0] == INVALID and new[1] == b"\xa5" * 8192
            assert normalized_selector_state(old[2]) == normalized_selector_state(new[2])
            suite.record("frontend-new-invalid-render", str(selector) + "-" + label, rejected_without_output=True)
        frame = struct.pack("<4Q", word("HRCFGM01"), 0, 0, 1) + b"x"
        values = [complete_frontend(suite, "renderer-short-output", role, 32, frame,
                                    frontend_workspace(41 if role == "original" else selector, reply=frame), 64)
                  for role in ("original", "current")]
        assert values[0][:2] == values[1][:2] and values[1][0] == GROW and get(values[1][1], 8) == 2
        need = get(values[1][1], 16)
        for output in (need - 1, need):
            values = [complete_frontend(suite, "renderer-exact-one-short", role, 32, frame,
                                        frontend_workspace(41 if role == "original" else selector, reply=frame), output)
                      for role in ("original", "current")]
            assert values[0][:2] == values[1][:2]
            assert normalized_selector_state(values[0][2]) == normalized_selector_state(values[1][2])
            assert values[1][0] == (GROW if output < need else 64)
            if output < need:
                assert get(values[1][1], 8) == 2 and get(values[1][1], 16) == need
        suite.record("frontend-new-render-growth", str(selector), exact_original_required_output=need,
                     exact_and_one_short_retained=True, complete_original_text_constructor_executed=True)
    for request in (b"", b"x", b"\0" * 63, b"x" * 64, b"\0" * 128):
        for output, capacity in ((0, 0), (63, 0), (64, 0), (64, 4096), (256, 8192)):
            values = [suite.call("complete-frontend-entry", "frontend-" + role,
                                 request, output, bytearray(capacity)) for role in ("original", "current")]
            assert values[0] == values[1]
            suite.record("frontend-original-full-entry", "%d-%d-%d" % (len(request), output, capacity), complete_raw_equal=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "source", "frontend", "gateway", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ("runtime", "hepta", "cold", "source", "frontend", "gateway"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    out = args.output.absolute()
    out.mkdir(mode=0o700)
    guard, commands, images, compiler, suite = Guard(), [], {}, None, None
    started = time.monotonic()
    report = dict(schema="hepta.runtime.observation-routing-native-qualification.v1", status="INCOMPLETE",
                  installed_public_route_qualified=False, body_owner_executed=False,
                  public_routes_registered=False, private_test_reply_transport=True)
    try:
        guard.capture(Path(sys.executable).resolve(strict=True))
        compiler, images, construction, selected, root = construct(args, out, guard, commands)
        suite = Suite(images, out, guard)
        gateway_controls(suite)
        frontend_controls(suite, root)
        for name, image in images.items():
            assert pin(ctypes.string_at(image._address, image._size)) == construction["components"][name]["image_identity"]
        compiler._recheck()
        write_json(out / "commands.json", commands)
        assert json.loads(guard.capture(out / "commands.json")) == commands
        guard.tree(out / "observations")
        guard.recheck()
        report.update(status="PASS", construction=pin(guard.capture(out / "CONSTRUCTION.json")),
                      original_complete_loader_selected_text=selected, controls=suite.rows,
                      control_count=len(suite.rows), actual_native_calls=suite.calls,
                      native_call_count=len(suite.calls), all_inputs_and_evidence_terminal_reread=True,
                      entire_borrowed_buffers_guarded=True, whole_workflow_qualified=False)
        print(json.dumps(dict(status="PASS", controls=len(suite.rows), actual_native_calls=len(suite.calls),
                              installed_public_route_qualified=False)), flush=True)
    except BaseException:
        report.update(status="FAIL", error=traceback.format_exc())
        if suite is not None:
            report.update(controls=suite.rows, actual_native_calls=suite.calls)
        raise
    finally:
        for image in images.values():
            image.close()
        report.update(elapsed_seconds=time.monotonic() - started, commands=commands,
                      inputs=guard.identities(), python=dict(path=sys.executable, version=sys.version))
        write_json(out / "RESULT.json", report)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
