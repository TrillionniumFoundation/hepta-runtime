#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the complete native startup carrier and race the real publication cell."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
import os
from pathlib import Path
import subprocess
from threading import Barrier

from qualify_binding import pack, sha, word
import qualify_controller_role_file as original_role
import qualify_controller_startup as startup


PTR = ctypes.c_void_p
SIZE = ctypes.c_uint64


class Mapping(ctypes.Structure):
    _fields_ = [("start", PTR), ("mapped", SIZE), ("address", PTR), ("size", SIZE)]

    def read(self, size, at=0):
        assert 0 <= at <= at+size <= self.size
        return ctypes.string_at(self.address+at,size)


class Carrier:
    def __init__(self, runtime, build, binary, receipt, catalog):
        self.catalog, self.names = catalog, receipt["role_order"]
        self.images = startup.load_images(runtime,build)
        self.library = ctypes.CDLL(str(binary))
        self.run = self.library.runtime_controller_startup_native
        self.run.argtypes = [PTR,PTR,SIZE,PTR,SIZE,PTR,PTR,PTR,SIZE,PTR]
        self.run.restype = ctypes.c_uint32
        self.unmap = self.library.runtime_controller_startup_unmap
        self.unmap.argtypes = [PTR]
        self.unmap.restype = None
        self.functions = (PTR*5)(*(self.images[name]._address for name in (
            "controller_startup","controller_role","controller_manifest","sha256","controller_manifest_error")))

    def invoke(self, path, pin, cell, capacity=131152):
        raw_path, raw_pin = os.fsencode(path), pin.encode()
        request = b"HCSRQ001" + pack(len(raw_path),len(raw_pin),len(self.catalog)) + (
            raw_path+raw_pin+self.catalog)
        source = ctypes.create_string_buffer(request,len(request))
        result = ctypes.create_string_buffer(capacity)
        ctypes.memset(ctypes.addressof(result), 0xA5, capacity)
        trace = (SIZE*(128*4))()
        used = SIZE()
        mapping = Mapping()
        code = self.run(ctypes.addressof(self.functions), ctypes.addressof(source), len(request),
                        ctypes.addressof(result), len(result), ctypes.addressof(cell),
                        ctypes.addressof(mapping), ctypes.addressof(trace), 128, ctypes.addressof(used))
        events = [tuple(trace[i*4:i*4+4]) for i in range(used.value)]
        assert used.value<=128 and source.raw==request, (hex(code),events)
        if code == startup.SHORT:
            assert result.raw == b"\xa5" * capacity and not mapping.address
            return None, {"short": True}, events
        assert 80 <= code <= capacity, (hex(code), events)
        assert result.raw[:8] == b"HCSRR001"
        stage, ordinal, detail, error, version, protocol, flags, size, count = (
            word(result.raw,i) for i in range(8,80,8))
        if stage:
            assert not mapping.address
            problem = dict(stage=stage,role=ordinal,detail=detail,errno=error)
            if stage == 6:
                assert code == 80 + size and count == 0
                problem["diagnostic"] = result.raw[80:code].decode()
            else:
                assert code == 80
            return None,problem,events
        assert mapping.address == cell.value
        installed = startup.Startup.inspect(self,mapping,version,protocol,flags,size,count)
        return mapping, installed, events

    def retire(self, mapping, cell):
        assert mapping.address==cell.value
        for i in range(2,20):
            row=mapping.read(16,startup.TABLE+80*i)
            if word(row,8):
                os.close(word(row,0))
        cell.value=None
        self.unmap(ctypes.addressof(mapping))

    def close(self):
        for image in self.images.values():
            image.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "receipt", "output", "original"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir()
    authoring = args.runtime / "authoring/public_process_v1"
    inputs = [authoring / name for name in (
        "controller_startup_carrier.c", "controller_startup_bridge.S",
        "controller_role_file_bridge.S",
    )]
    source_hashes = {path.name: sha(path.read_bytes()) for path in inputs}
    carrier = args.output / "controller-startup-carrier.so"
    command = ["cc", "-shared", "-fPIC", "-Wl,-z,noexecstack", "-Wall", "-Wextra",
               "-Werror", "-o", str(carrier), *map(str, inputs)]
    subprocess.run(command, check=True)
    receipt=json.loads(args.receipt.read_bytes())
    catalog=(args.runtime/"src/mcp/hia_tool_catalog.json").read_bytes()
    runner=Carrier(args.runtime,args.build, carrier, receipt, catalog)
    oracle=args.original
    elf=original_role.executable(args.output)
    before=set(os.listdir("/proc/self/fd"))
    outcomes=[]
    try:
        variants={}
        for version in (1,6,25,26):
            directory=args.output/f"installed-v{version}"
            files=startup.make_release(directory,runner.names,catalog,elf,version)
            manifest=directory/runner.names[0]
            pin=startup.write_manifest(manifest,files,version)
            variants[version]=(manifest,pin,files)
            cell=PTR()
            owner,state,trace=runner.invoke(manifest,pin,cell)
            try:
                original=original_role.original(oracle,manifest,pin)
                assert state==original|{"version":version}
                assert [entry[1] for entry in trace if entry[0]==3]==[0,*startup.logical_roles(version)]
                outcomes.append({"case":f"native-carrier-v{version}","installed":state,"effects":trace})
            finally:
                runner.retire(owner,cell)
        manifest,pin,files=variants[26]
        corrupted=manifest.parent/"bad-final-role.json"
        corrupt=dict(files)
        corrupt[runner.names[19]]="x"*64
        bad_pin=startup.write_manifest(corrupted,corrupt)
        cell=PTR()
        nothing,problem,trace=runner.invoke(corrupted,bad_pin,cell)
        assert nothing is None and not cell.value and problem["role"]==19
        assert [row[1] for row in trace if row[0]==6]==list(range(2,19))
        expected=original_role.original(oracle,corrupted,bad_pin)
        assert expected["error"]==startup.error_text(problem,runner.names,corrupted)
        outcomes.append({"case":"native-carrier-last-role-rollback","failure":problem,"effects":trace})
        bad_manifest = manifest.parent / "typed-malformed.json"
        raw = b'{"schema":1.234567890123456789,"files":{}}'
        bad_manifest.write_bytes(raw)
        expected = original_role.original(oracle,bad_manifest,sha(raw))["error"]
        empty = PTR()
        nothing,problem,events = runner.invoke(bad_manifest,sha(raw),empty)
        assert nothing is None and not empty.value
        assert problem["stage"] == 6 and problem["diagnostic"] == expected
        assert [row[1] for row in events if row[0] == 3] == [0]
        assert [row[0] for row in events].count(8) == 1
        assert not any(row[0] == 7 for row in events)
        outcomes.append({"case":"native-carrier-typed-diagnostic","failure":problem,"effects":events})
        nothing,problem,events = runner.invoke(bad_manifest,sha(raw),empty,capacity=80)
        assert nothing is None and problem == {"short":True} and not empty.value
        outcomes.append({"case":"native-carrier-short-output-no-prefix","effects":events})
        barrier=Barrier(2)

        def concurrent():
            barrier.wait()
            return runner.invoke(manifest,pin,cell)

        with ThreadPoolExecutor(max_workers=2) as pool:
            one=pool.submit(concurrent)
            two=pool.submit(concurrent)
            answers=[one.result(),two.result()]
        winner,state,win_trace=next(item for item in answers if item[0] is not None)
        empty,denied,loss_trace=next(item for item in answers if item[0] is None)
        try:
            assert empty is None and denied["stage"]==10
            assert state==original_role.original(oracle,manifest,pin)|{"version":26}
            assert [row[1] for row in loss_trace if row[0]==6]==list(range(2,20))
            outcomes.append({"case":"simultaneous-startup-one-owner","winner":state,"other":denied,
                             "winner_effects":win_trace,"other_effects":loss_trace})
        finally:
            runner.retire(winner,cell)
        assert set(os.listdir("/proc/self/fd"))==before
    finally:
        runner.close()
    assert source_hashes == {path.name: sha(path.read_bytes()) for path in inputs}
    result = {
        "status": "PASS",
        "cases": outcomes,
        "carrier_build_command": command,
        "carrier_source_sha256": source_hashes,
        "native_carrier_sha256": sha(carrier.read_bytes()),
        "original_rust_elf_sha256": sha(oracle.read_bytes()),
        "native_construction_sha256": sha((args.build / "CONSTRUCTION.json").read_bytes()),
        "public_route_qualified": False,
    }
    (args.output/"RESULT.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(f"{len(outcomes)} complete native-carrier cases, including concurrent publication")


if __name__=="__main__":
    main()
