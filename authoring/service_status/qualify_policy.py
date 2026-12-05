#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute native fixed-command and service-controller policies, without fallback."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
SHA = lambda data: hashlib.sha256(data).hexdigest()
PROPERTIES = b"--property=LoadState,ActiveState,SubState,UnitFileState,Result,MainPID,ExecMainStatus,Description,InvocationID"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "command", "controller", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.runtime / "scripts"))
    from hia_native_loader import NativeModule
    command = NativeModule(args.command, manifest_sha256=SHA(args.command.read_bytes()))
    controller = NativeModule(args.controller, manifest_sha256=SHA(args.controller.read_bytes()))
    args.output.mkdir(parents=True, exist_ok=False)
    rows = []

    def record(label, actual, expected):
        row = dict(case=label, actual=actual, expected=expected, exact=actual == expected)
        rows.append(row)
        assert row["exact"], row

    def frame(name, scope, uid, env, info=(0, 0, 0, 0)):
        raw = b"".join(Q(len(value)) + value + b"\0" for value in env)
        return b"SVCMD001" + Q(len(name), scope, uid, len(raw), len(env), *info) + name + raw

    def decode(raw):
        assert raw[:8] == b"HSDCMD01"
        executable, argc, envc, flags, size, zero0, zero1 = struct.unpack_from("<7Q", raw, 8)
        assert size == len(raw) and zero0 == zero1 == 0 and raw[64+executable] == 0
        at = 65 + executable
        values = []
        for _ in range(argc + envc):
            length, = struct.unpack_from("<Q", raw, at)
            assert raw[at+8+length] == 0
            values.append(raw[at+8:at+8+length].hex())
            at += 9 + length
        assert at == size
        return dict(executable=raw[64:64+executable].hex(), argv=values[:argc],
                    environment=values[argc:], flags=flags)

    for uid in (0, 1, 1000, 4294967295):
        for env in ([], [b"PATH=/usr/bin:/bin", b"A=1"],
                    [b"A=first", b"XDG_RUNTIME_DIR=/foreign", b"A=second", b"Z=\xff",
                     b"DBUS_SESSION_BUS_ADDRESS=foreign", b"invalid", b"=invalid"]):
            for name in (b"sshd.service", b"-", b"a"*128):
                for scope in (0, 1):
                    root = b"/run/user/" + str(uid).encode()
                    info = (0, 0o40700, uid, 1) if scope else (0, 0, 0, 0)
                    wire = frame(name, scope, uid, env, info)
                    result, output, _ = command.invoke_raw(wire, output_capacity=16384, workspace_capacity=1024)
                    assert result == 64 and output[:8] == b"HRWRR001"
                    status, length = struct.unpack_from("<2Q", output, 8)
                    assert status == 0
                    argv = [b"systemctl"] + ([b"--user"] if scope else [])
                    argv += [b"show", b"--no-pager", PROPERTIES, b"--", name]
                    expected_env = list(env)
                    if scope:
                        mapped = {}
                        for item in env:
                            key, sep, _ = item.partition(b"=")
                            if key and sep and key not in (b"XDG_RUNTIME_DIR", b"DBUS_SESSION_BUS_ADDRESS"):
                                mapped.setdefault(key, item)
                        expected_env = list(mapped.values()) + [b"XDG_RUNTIME_DIR="+root,
                            b"DBUS_SESSION_BUS_ADDRESS=unix:path="+root+b"/bus"]
                    record("command-"+str(len(rows)), decode(output[64:64+length]),
                           dict(executable=b"systemctl".hex(), argv=[x.hex() for x in argv],
                                environment=[x.hex() for x in expected_env], flags=6))
        request = frame(b"sshd", 1, uid, [])
        returned, output, _ = command.invoke_raw(request, output_capacity=2048, workspace_capacity=1024)
        root = b"/run/user/" + str(uid).encode()
        record("stat-request-"+str(uid), (returned, output[:24].hex(), output[64:65+len(root)].hex()),
               (64, (b"HRWRR001"+Q(4,len(root))).hex(), (root+b"\0").hex()))
        for info in ((2,0,0,1), (0,0o120777,uid,1), (0,0o40700,uid^1,1)):
            returned, output, _ = command.invoke_raw(frame(b"sshd",1,uid,[],info), output_capacity=2048, workspace_capacity=1024)
            record("stat-reject-"+str(len(rows)), (returned,output[:16].hex()), (64,(b"HRWRR001"+Q(3)).hex()))

    for count in (1,2,64):
        names = [b"unit-"+str(i).encode() for i in range(count)]
        wire = b"SVCRQ001"+Q(count)+b"".join(Q(len(name))+name for name in names)
        actual = controller.invoke(wire, output_capacity=4096, workspace_capacity=1024)
        offsets = []
        at = 16
        for name in names:
            offsets += [at+8, len(name)]
            at += 8+len(name)
        record("requests-"+str(count), actual.hex(), (b"SVCRP001"+Q(count,*offsets)).hex())
    for elapsed in (0,1,2999999999,3000000000,12000000000,14999999999,15000000000,15000000001,2**64-1):
        actual = controller.invoke(b"SVCBG001"+Q(0,elapsed), output_capacity=32, workspace_capacity=0)
        remaining = max(0,15000000000-elapsed)
        expected = b"SVCBR001"+Q(int(not remaining), min(3000000000,remaining),remaining)
        record("budget-"+str(elapsed), actual.hex(), expected.hex())
    for kind,reason,error,status,stdout,stderr in ((0,0,0,0,b"x",b"y"), (0,0,0,256,b"",b""),
            (0,0,0,9,b"",b""), (0,0,0,0,b"a\r\nb\rc",b"x\r\ny\r\rz"),
            (0,0,0,0,b"\xff",b""), (1,403,0,0,b"partial",b""),
            (1,402,0,0,b"",b""), (1,404,2,0,b"",b"")):
        wire = b"SVCCP001"+Q(kind,reason,error,status,len(stdout),len(stderr),0)+stdout+stderr
        returned, output, _ = controller.invoke_raw(wire,output_capacity=4096,workspace_capacity=0)
        assert returned == 40
        actual = output[:returned]
        answer = 0 if kind==0 and stdout!=b"\xff" else (2 if kind==1 and reason==403 else 3)
        code = ((status>>8)&255) if not status&127 else -(status&127)
        normalized = [value.replace(b"\r\n",b"\n").replace(b"\r",b"\n") for value in (stdout,stderr)]
        expected = b"SVCCR001"+Q(answer,(code if answer==0 else 0)&(2**64-1),
                                 len(normalized[0]) if answer==0 else 0,len(normalized[1]) if answer==0 else 0)
        record("capture-"+str(len(rows)),actual.hex(),expected.hex())
        if answer == 0:
            record("capture-newlines-"+str(len(rows)),output[64:64+sum(map(len,normalized))].hex(),b"".join(normalized).hex())
    for count in (1,2,64):
        with controller.session(output_capacity=32,workspace_capacity=64) as session:
            actual = session.invoke(b"SVCSQ001"+Q(0,count))
            record("sequence-init-"+str(count),actual.hex(),(b"SVCSO001"+Q(1,0,0)).hex())
            for index in range(count):
                actual = session.invoke(b"SVCSQ001"+Q(1,0))
                record("sequence-user-"+str(len(rows)),actual.hex(),(b"SVCSO001"+Q(1,index,1)).hex())
                actual = session.invoke(b"SVCSQ001"+Q(1,0))
                record("sequence-render-"+str(len(rows)),actual.hex(),(b"SVCSO001"+Q(2,index,1)).hex())
                actual = session.invoke(b"SVCSQ001"+Q(2,0))
                record("sequence-next-"+str(len(rows)),actual.hex(),(b"SVCSO001"+Q(3 if index+1==count else 1,index+1,0)).hex())
    with controller.session(output_capacity=32,workspace_capacity=64) as session:
        session.invoke(b"SVCSQ001"+Q(0,1))
        actual = session.invoke(b"SVCSQ001"+Q(3,0))
        record("sequence-cancel",actual.hex(),(b"SVCSO001"+Q(4,0,0)).hex())
        result,output,_ = session.invoke_raw(b"SVCSQ001"+Q(1,0))
        record("sequence-after-cancel",result,0xffffffff)
    for count in (1,2,64):
        values = [{"name":"unit-"+str(i)} for i in range(count)]
        with controller.session(output_capacity=8192,workspace_capacity=8192) as session:
            assert session.invoke(b"SVCAG001"+Q(0,count))==b""
            for i,value in enumerate(values):
                wire = b"SVCAG001"+Q(1,i)+json.dumps(value,separators=(",",":")).encode()
                actual = session.invoke(wire)
                if i<count-1:
                    assert actual==b""
            expected = json.dumps({"services":values},separators=(",",":")).encode()
            record("aggregate-"+str(count),actual.hex(),expected.hex())
    invalid = [b"", b"SVCRQ001"+Q(0), b"SVCRQ001"+Q(65), b"SVCRQ001"+Q(1,3)+b"a b",
               b"SVCRQ001"+Q(1,1)+b"aX", b"SVCBG001"+Q(2,1), b"SVCAG001"+Q(1,0)+b"{}"]
    for wire in invalid:
        result,output,_ = controller.invoke_raw(wire,output_capacity=1024,workspace_capacity=1024,output_fill=167)
        record("reject-"+str(len(rows)),(result,SHA(output)),(0xffffffff,SHA(bytes([167])*1024)))
    (args.output/"observations.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n")
    report = dict(schema="hepta.runtime.service-status-policy.qualification.v1",cases=len(rows),
                  exact=True, native_image_executed=True, semantic_fallback=False,
                  public_route_qualified=False,command_manifest=SHA(args.command.read_bytes()),
                  controller_manifest=SHA(args.controller.read_bytes()),
                  observations_sha256=SHA((args.output/"observations.json").read_bytes()))
    (args.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
