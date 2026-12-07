#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute native mux argv construction, preserving command and input bytes."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, offset=0: struct.unpack_from("<Q", raw, offset)[0]


def request(master, target, command, socket, stdin, env):
    tail = b"".join(Q(len(value)) + value + b"\0" for value in env)
    return b"HSMXQ001" + Q(master, len(target), len(command), len(socket), len(stdin), len(tail), len(env)) + target + command + socket + stdin + tail


def expected(master, target, command, socket):
    values = [b"ssh", b"-T", b"-o", b"BatchMode=yes", b"-o", b"ConnectTimeout=8", b"-o",
              b"StrictHostKeyChecking=yes", b"-o", b"ForwardAgent=no", b"-o",
              b"ControlMaster=yes" if master else b"ControlMaster=no", b"-S", socket,
              b"-o", b"ControlPersist=no", b"-o", b"ForkAfterAuthentication=no",
              b"-o", b"ClearAllForwardings=yes", b"-o", b"PermitLocalCommand=no", b"-o", b"RemoteCommand=none"]
    values += [b"-N", b"-n"] if master else [b"-o", b"ProxyCommand=/usr/bin/false"]
    values += [target] if master else [target, command]
    return values


def decode(raw):
    assert raw[:8] == b"HSMXR001" and U(raw, 48) == U(raw, 56) == 0
    size, stdin_size, argc, flags = [U(raw, at) for at in (16, 24, 32, 40)]
    assert len(raw) == 64 + size + stdin_size
    command = raw[64:64+size]
    assert command[:8] == b"HSDCMD01" and U(command, 8) == 3 and U(command, 16) == argc
    assert U(command, 32) == flags and U(command, 40) == size
    assert U(command, 48) == U(command, 56) == 0 and command[64:68] == b"ssh\0"
    at, values = 68, []
    for _ in range(argc + U(command, 24)):
        length = U(command, at)
        at += 8
        values.append(command[at:at+length])
        assert command[at+length] == 0
        at += length + 1
    assert at == size
    return values[:argc], values[argc:], raw[64+size:], flags


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    metadata = json.loads((build / "BUILD.json").read_bytes())
    member = metadata["members"]["wire"]
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    report = dict(schema="hepta.runtime.ssh-master-wire.native.v1", status="RUNNING", build=metadata,
        qualifier=PIN(Path(__file__)), cases=[], commands_executed=0,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    with NativeModule(member["manifest_path"], manifest_sha256=member["manifest"]["sha256"]) as module:
        for index, (target, command, socket, stdin, env) in enumerate((
            (b"hia-master-native", b"printf 'master-native\\n'", b"/tmp/hs-0123456789abcdef/c", b"abc\0def", [b"PATH=/usr/bin:/bin"]),
            (b"target with spaces", b"quoted ' value \" $literal\n", b"/tmp/space root/c", bytes(range(256)), [b"A=x=y", b"B=quoted ' "] ),
            ("host-雪".encode(), "printf '雪'".encode(), "/tmp/雪/c".encode(), b"", []),
            (b"host", b"", b"/c", b"", [b"PATH=/bin"]),
        )):
            for master in (0, 1):
                actual_command, actual_stdin = (b"", b"") if master else (command, stdin)
                wire = request(master, target, actual_command, socket, actual_stdin, env)
                code, raw, _ = module.invoke_raw(wire, output_capacity=65536, workspace_capacity=4096)
                assert code < 65536
                raw = raw[:code]
                argv, environment, input_bytes, flags = decode(raw)
                assert argv == expected(master, target, actual_command, socket)
                assert environment == env and input_bytes == actual_stdin and flags == (28 if master else 7)
                path = out / f"case-{index}-{'master' if master else 'passenger'}.bin"
                path.write_bytes(raw)
                report["cases"].append(dict(name=path.stem, passed=True, result=PIN(path), argc=len(argv), flags=flags))
        base = request(0, b"host", b"true", b"/tmp/hs-0123456789abcdef/c", b"", [b"PATH=/usr/bin:/bin"])
        damaged = [("mode", base[:8]+Q(2)+base[16:]), ("target-nul", request(0,b"h\0st",b"true",b"/c",b"",[])),
                   ("command-nul", request(0,b"host",b"tr\0ue",b"/c",b"",[])),
                   ("socket-relative", request(0,b"host",b"true",b"relative",b"",[])),
                   ("socket-bound", request(0,b"host",b"true",b"/"+b"s"*90,b"",[])),
                   ("master-command", request(1,b"host",b"true",b"/c",b"",[])),
                   ("master-input", request(1,b"host",b"",b"/c",b"x",[])),
                   ("environment-nul", request(0,b"host",b"true",b"/c",b"",[b"A=\0x"])),
                   ("environment-trailing",base+b"x"), ("truncated",base[:-1])]
        for label, wire in damaged:
            code, _, _ = module.invoke_raw(wire, output_capacity=65536, workspace_capacity=4096)
            assert code == 0xFFFFFFFF, (label, code)
            report["cases"].append(dict(name=label, passed=True, refused=code))
        code, _, _ = module.invoke_raw(base, output_capacity=64, workspace_capacity=4096)
        assert code == 0xFFFFFFFE
        report["cases"].append(dict(name="small-output", passed=True, refused=code))
    assert report["qualifier"] == PIN(Path(__file__))
    report["status"] = "NATIVE_MASTER_WIRE_PASS"
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2)+"\n")
    print(json.dumps(dict(status=report["status"], native_cases=len(report["cases"]), report=PIN(out / "report.json"))))


if __name__ == "__main__":
    main()
