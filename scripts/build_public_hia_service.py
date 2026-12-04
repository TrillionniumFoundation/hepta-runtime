#!/usr/bin/env python3
"""Build the public HIA service from its complete bound native source graph.

Every policy and companion is freshly compiled by the original four admitted
native roots. The bridge, audit and service are composed by their unchanged HIA
packers. No previous release executable is a construction input.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
SHA = lambda value: hashlib.sha256(value).hexdigest()
PIN = lambda value: {"bytes": len(value), "sha256": SHA(value)}
JSON = lambda value: (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def require(value, message):
    if not value:
        raise ValueError(message)

def fresh(path, raw, mode=0o600):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)

def build(runtime, hepta, bootstrap, output):
    runtime, hepta, bootstrap = (p.resolve(strict=True) for p in (runtime, hepta, bootstrap))
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    sys.dont_write_bytecode = True
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith(("hepta.", "tools.")):
            location = getattr(module, "__file__", None)
            require(not location or Path(location).resolve().is_relative_to(hepta),
                    "A different Hepta package was already loaded.")
    sys.path.insert(0, str(hepta))
    author_path = runtime / "authoring/public_hia_owner/author_service_lease.py"
    spec = importlib.util.spec_from_file_location("public_hia_service_lease_author", author_path)
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    generated = author.outputs(runtime, hepta)
    for name, raw in generated.items():
        require((runtime / name).read_bytes() == raw, "Derived lease source differs: " + name)

    from tools import generate_hia_mcp_service as service
    from tools import generate_hia_mcp_job_bridge as bridge
    from tools import generate_hia_mcp_request_audit as audit
    from tools.qualify_hia_mcp_request_history_seed import HistorySeeds
    from tools.hia_native_seed_test_support import PINS
    from hepta.hia_json_preflight_native import NativeHiaJsonImage

    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(hepta), *args])
    require(git("rev-parse", "HEAD").strip().decode() == author.F3_COMMIT
            and git("rev-parse", "HEAD^{tree}").strip().decode() == author.F3_TREE,
            "The complete native service source tree differs.")
    tree = {}
    for record in git("ls-tree", "-rz", "HEAD").split(b"\0"):
        if record:
            metadata, path = record.split(b"\t", 1)
            mode, kind, oid = metadata.split()
            tree[path.decode()] = (mode, kind, oid)
    frozen = {}
    def capture(path):
        path = path.resolve(strict=True)
        root, prefix = (hepta, "hepta:") if path.is_relative_to(hepta) else (runtime, "runtime:")
        require(path.is_relative_to(root), "Construction input escaped its source tree.")
        relative = path.relative_to(root).as_posix()
        key = prefix + relative
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and all(not p.is_symlink() for p in [path, *path.parents] if p != root.parent),
                "Construction input is not an ordinary source file: " + key)
        raw = path.read_bytes()
        after = path.lstat()
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(identity(before) == identity(after), "Construction input changed: " + key)
        if root == hepta:
            require(relative in tree, "Hepta input is not tracked: " + relative)
            mode, kind, oid = tree[relative]
            actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            require(kind == b"blob" and mode in (b"100644", b"100755")
                    and oid.decode() == actual
                    and bool(before.st_mode & 0o111) == (mode == b"100755"),
                    "Hepta input differs from the bound tree: " + relative)
        row = {"path": str(path), "mode": stat.S_IMODE(before.st_mode), **PIN(raw)}
        if key in frozen:
            require(frozen[key][0] == row and frozen[key][1] == raw,
                    "Repeated construction input differs: " + key)
        frozen[key] = (row, raw)
        return raw

    capture(Path(__file__))
    capture(author_path)
    for name in generated:
        capture(runtime / name)
    for name in author.INPUTS:
        capture(hepta / name)
    for name in ("seed_word_backend", "seed_div_word_backend", "seed_backend_filter_packer"):
        capture(hepta / "examples/hia_bootstrap" / (name + ".hepta"))
    for name in ("tools/hia_mcp_service_syscalls.S", "tools/hia_mcp_job_bridge_syscalls.S",
                 "tools/hia_mcp_request_audit_syscalls.S"):
        capture(hepta / name)
    require((hepta / "tools/hia_mcp_request_audit_syscalls.S").read_text() == audit.adapter_source(),
            "The complete original audit adapter differs.")
    templates = {"bridge": (*bridge.template(), bridge.ROLES, bridge.PACKER_MAGIC, 8 << 20),
                 "audit": (*audit.template(), audit.ROLES, audit.PACK_MAGIC, 16 << 20),
                 "service": (*service.template(), service.ROLES, b"HIAMSP03", 64 << 20)}
    paths = {}
    for role in (*bridge.ROLES, "packer"):
        paths["bridge." + role] = hepta / bridge.COMPANIONS.get(
            role, "examples/hia_bootstrap/mcp_job_bridge_" + role + ".hepta")
    for role in (*audit.ROLES, "packer"):
        paths["audit." + role] = hepta / ("examples/hia_bootstrap/mcp_request_audit_" + role + ".hepta")
    for role in (*service.ROLES[:-2], "packer"):
        paths["service." + role] = (runtime / author.PATHS[role] if role in author.PATHS else
            hepta / service.COMPANIONS.get(role, "examples/hia_bootstrap/mcp_service_" + role + ".hepta"))
    buffers = {key: capture(path) for key, path in paths.items()}
    for module in tuple(sys.modules.values()):
        path = getattr(module, "__file__", None)
        if path and Path(path).resolve().is_relative_to(hepta):
            capture(Path(path))
    seeds = HistorySeeds(hepta, bootstrap, output / "native")
    report = {"schema": "hepta.runtime.public-hia-owner.service-build.v1",
              "status": "FAILED", "hepta_source_commit": author.F3_COMMIT,
              "hepta_source_tree": author.F3_TREE, "native_root_pins": PINS,
              "runtime_source": str(runtime), "hepta_source": str(hepta),
              "all_service_bridge_audit_sources_freshly_compiled": True,
              "prior_release_executable_used": False, "images": {}, "products": {},
              "controls": [], "whole_cold_qualified": False,
              "installed_worker_qualified": False, "public_runtime_qualified": False}
    images, by_source = {}, {}
    started = time.monotonic()
    try:
        for key, raw in buffers.items():
            digest = SHA(raw)
            if digest not in by_source:
                by_source[digest] = seeds.compile(raw, "div-word")
            flat = by_source[digest]
            require(0 < len(flat) <= 1 << 20, "Native image exceeds its original capacity: " + key)
            images[key] = flat
            fresh(output / (key + ".flat"), flat)
            report["images"][key] = {"source": str(paths[key]), "source_pin": PIN(raw), "image": PIN(flat)}
            print("NATIVE_PUBLIC_SERVICE_COMPILED", key, len(flat), SHA(flat), flush=True)

        guard = bytes(range(16))
        def checked_call(label, packer, wire, capacity, expected_code, payload):
            source = ctypes.create_string_buffer(guard + wire + guard, len(wire) + 32)
            result = ctypes.create_string_buffer(guard + b"\xa5" * capacity + guard, capacity + 32)
            work = ctypes.create_string_buffer(guard + b"\x5a" * 4096 + guard, 4128)
            original_source, original_work = source.raw, work.raw
            code = NativeHiaJsonImage(packer, SHA(packer))
            actual = int(code._entry(ctypes.byref(source, 16), len(wire), ctypes.byref(result, 16),
                                    capacity, ctypes.byref(work, 16), 4096))
            expected = guard + payload + b"\xa5" * (capacity - len(payload)) + guard
            require(actual == expected_code and result.raw == expected and source.raw == original_source
                    and work.raw == original_work, "Complete native packing observation differs: " + label)
            report["controls"].append({"case": label, "return": actual, "input": PIN(wire),
                "whole_output": PIN(result.raw), "whole_workspace": PIN(work.raw),
                "output_capacity": capacity, "all_buffers_and_guards_equal": True})
            return result.raw[16:16 + len(payload)]

        def compose(group, embedded=()):
            prefix, holes, roles, magic, capacity = templates[group]
            parts = [images[group + "." + role] for role in (roles[:-2] if embedded else roles)] + list(embedded)
            extra = b"".join(hashlib.sha256(part).digest() for part in embedded)
            wire = struct.pack("<8s" + "Q" * len(parts), magic, *map(len, parts)) + extra + b"".join(parts)
            expected = bytearray(prefix)
            size = len(prefix) + sum(map(len, parts))
            struct.pack_into("<2Q", expected, 96, size, size)
            target = len(prefix)
            for role, part in zip(roles, parts, strict=True):
                at = holes[role]
                struct.pack_into("<I", expected, at, target - at - 4)
                target += len(part)
            if embedded:
                for role, part in zip(("bridge", "audit"), embedded, strict=True):
                    struct.pack_into("<I", expected, holes[role + "_size"], len(part))
                    expected[holes[role + "_pin"]:holes[role + "_pin"] + 32] = hashlib.sha256(part).digest()
            expected = bytes(expected) + b"".join(parts)
            packer = images[group + ".packer"]
            elf = checked_call(group + ".complete", packer, wire, capacity, len(expected), expected)
            for label, bad in (("truncated", wire[:-1]), ("trailing", wire + b"\0"),
                               ("wrong-magic", b"\0" * 8 + wire[8:])):
                checked_call(group + "." + label, packer, bad, capacity, 4294967295, b"")
            checked_call(group + ".short-output", packer, wire, len(expected) - 1, 4294967294, b"")
            filename = {"bridge": "hia-mcp-job-bridge", "audit": "hia-mcp-request-audit",
                        "service": "hia-mcp-service-lease-v1"}[group]
            fresh(output / filename, elf, 0o500)
            report["products"][group] = {"file": filename, **PIN(elf),
                "roles": {role: PIN(part) for role, part in zip(roles, parts, strict=True)},
                "native_packer": PIN(packer), "complete_template_equal": True}
            return elf
        bridge_elf, audit_elf = compose("bridge"), compose("audit")
        compose("service", (bridge_elf, audit_elf))
        require(author.outputs(runtime, hepta) == generated, "Lease source derivation changed during compilation.")
        for key, (row, raw) in list(frozen.items()):
            require(capture(Path(row["path"])) == raw, "Terminal source differs: " + key)
        report.update(status="PASS", input_sources={key: row for key, (row, _) in sorted(frozen.items())},
                      all_inputs_terminal_stable=True, elapsed_seconds=time.monotonic() - started)
        return report
    finally:
        seeds.save()
        report["construction"] = {"file": "native/construction.json", **PIN((output / "native/construction.json").read_bytes())}
        fresh(output / "component.json", JSON(report))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, default=ROOT)
    for name in ("hepta", "bootstrap", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = build(args.runtime, args.hepta, args.bootstrap, args.output)
    print(json.dumps({"status": report["status"], "products": report["products"],
                      "controls": len(report["controls"])}, sort_keys=True))

if __name__ == "__main__":
    main()
