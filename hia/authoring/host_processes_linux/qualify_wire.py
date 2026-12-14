#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the existing HIA SSH wire owner and retain its exact command bytes.

This observer does not implement the production transport or its global-slot
registration. The retained packet can be executed by an external SSH observer.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import struct
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
WORD = lambda value: int.from_bytes(value.encode(), "little")


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "helper", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    helper = args.helper.resolve(strict=True)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    selected = ("native/host_processes_wire.hepta", "native/host_processes_wire_composition.json",
                "scripts/hia_native_build.py", "scripts/hia_native_loader.py",
                "src/mcp/runtime/ssh.rs", "authoring/host_processes_linux/qualify_wire.py")
    before = {path: PIN(root / path) for path in selected}
    before["helper"] = PIN(helper)
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    from hia_native_loader import NativeModule
    builder = NativeBuild(args.compiler, out / "build")
    manifest = builder.compile("host-processes-wire", root / selected[0], standalone=None)
    target = args.target.encode()
    command = shlex.quote(str(helper)).encode()
    stdin = words(WORD("HPNQ0001"), 0, 1, 0)
    request = words(3544386032537653320, 0, len(target), 32, 20000000000, 0, 0, 0) + target + stdin
    helper_bytes = helper.stat().st_size
    bootstrap = words(3544386036598788936, helper_bytes, helper_bytes // 65536,
                      helper_bytes % 65536, 0, 0, 0, len(command)) + command
    environment = b"PATH=/usr/bin:/bin"
    environment_wire = words(len(environment)) + environment + b"\0"
    wire = words(3544386032320860232, 0, len(request), len(bootstrap), len(environment_wire), 1, helper_bytes, 0)
    wire += request + bootstrap + environment_wire
    (out / "wire-request.bin").write_bytes(wire)
    report = dict(schema="hepta.runtime.host-processes-linux.wire-execution.v1",
        inputs=before, manifest=PIN(manifest), public_route_qualified=False,
        production_activated=False, production_transport_implemented=False,
        fixture_bootstrap_receipt=True, cases=[])
    with NativeModule(manifest, manifest_sha256=PIN(manifest)["sha256"]) as module:
        code, raw, _ = module.invoke_raw(wire, output_capacity=65536, workspace_capacity=4096)
        assert code == 64
        header = struct.unpack_from("<8Q", raw)
        assert header[0] == 3544386036615827528 and header[1] == 0 and header[3] == 32
        command_raw = raw[64:64 + header[2]]
        stdin_raw = raw[64 + header[2]:96 + header[2]]
        assert stdin_raw == stdin
        command_header = struct.unpack_from("<8Q", command_raw)
        assert command_header == (3544408005372302152, 3, 12, 1, 7, len(command_raw), 0, 0)
        assert command_raw[64:68] == b"ssh\0"
        at, arguments = 68, []
        for index in range(12):
            size, = struct.unpack_from("<Q", command_raw, at)
            at += 8
            arguments.append(command_raw[at:at + size])
            assert command_raw[at + size] == 0
            at += size + 1
        assert arguments == [b"ssh", b"-T", b"-o", b"BatchMode=yes", b"-o", b"ConnectTimeout=8",
                             b"-o", b"StrictHostKeyChecking=yes", b"-o", b"ForwardAgent=no", target, command]
        size, = struct.unpack_from("<Q", command_raw, at)
        assert command_raw[at + 8:at + 8 + size] == environment
        assert command_raw[at + 8 + size:] == b"\0"
        (out / "command.bin").write_bytes(command_raw)
        (out / "stdin.bin").write_bytes(stdin_raw)
        packet = dict(schema="hepta.runtime.host-processes-linux.ssh-observer-packet.v1",
            argv_base64=[base64.b64encode(value).decode() for value in arguments],
            environment_base64=[base64.b64encode(environment).decode()],
            stdin_base64=base64.b64encode(stdin_raw).decode(), timeout_seconds=20,
            command=PIN(out / "command.bin"), stdin=PIN(out / "stdin.bin"), helper=PIN(helper))
        save(out / "SSH.json", packet)
        report["cases"].append(dict(name="original-fixed-ssh-argv-stdin-environment", passed=True))
        for label, offset in (("outer-magic", 0), ("outer-reserved", 56), ("capture-magic", 64),
                ("capture-timeout", 96), ("helper-magic", 128 + len(target)),
                ("bootstrap-magic", 64 + len(request)),
                ("bootstrap-generation", 80 + len(request)),
                ("bootstrap-slot", 88 + len(request))):
            damaged = bytearray(wire)
            damaged[offset] ^= 1
            refusal, _, _ = module.invoke_raw(bytes(damaged), output_capacity=65536, workspace_capacity=4096)
            assert refusal == 0xFFFFFFFF, (label, refusal)
            report["cases"].append(dict(name=label, passed=True, code=refusal))
    builder._recheck()
    assert before == {**{path: PIN(root / path) for path in selected}, "helper": PIN(helper)}
    report.update(status="NATIVE_WIRE_PASS", packet=PIN(out / "SSH.json"))
    save(out / "report.json", report)
    print(json.dumps(dict(status=report["status"], passed=len(report["cases"]), packet=packet)))


if __name__ == "__main__":
    main()
