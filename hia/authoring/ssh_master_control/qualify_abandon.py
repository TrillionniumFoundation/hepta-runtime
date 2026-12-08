#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute strict parent-selection capability controls on the native HIA image."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

PIN=lambda path:dict(bytes=path.stat().st_size,sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q=lambda *values:struct.pack("<"+"Q"*len(values),*values)
U=lambda raw,at=0:struct.unpack_from("<Q",raw,at)[0]
WAIT,INVALID,MAXIMUM=0xFFFFFFDF,0xFFFFFFFF,(1<<64)-1


def initial():
    root=b"/tmp/hs-0123456789abcdef";socket=root+b"/c"
    return b"HSMCQ001"+Q(0,7,11,13,123456,1000,3,55,200,0,len(root),len(socket),100,0,0)+root+socket


def stat_bytes(socket=False):
    raw=bytearray(144);raw[:24]=Q(3,56 if socket else 55,1 if socket else 2)
    struct.pack_into("<II",raw,24,0o140600 if socket else 0o40700,1000)
    return bytes(raw)


def ack(effect,value=0,payload=b""):
    return b"HSMCA001"+Q(7,U(effect,16),U(effect,8),value&MAXIMUM,len(payload),100,1,0,0,0,0,0,0,0,0)+payload


def abandon(effect):
    return b"HSMCD001"+Q(7,U(effect,16),11,13,123456,0,0,0,0,0,0,0,0,0,0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();root=args.runtime.resolve(strict=True);build=args.build.resolve(strict=True);out=args.output.absolute()
    out.mkdir(parents=True,exist_ok=False)
    metadata=json.loads((build/"BUILD.json").read_bytes());sys.path.insert(0,str(root/"scripts"))
    from hia_native_loader import NativeModule
    cases=[]

    def passed(name):
        cases.append(dict(name=name,passed=True,synthetic_receipts=True,physical_effects_executed=False))

    def call(session,wire,wanted):
        code,raw,work=session.invoke_raw(wire);assert code==wanted,(code,wanted,raw.hex())
        return raw,work

    with NativeModule(metadata["manifest_path"],manifest_sha256=metadata["manifest"]["sha256"]) as module:
        make=lambda:module.session(output_capacity=256,workspace_capacity=1024)
        with make() as session:
            _,work=call(session,b"HSMCD001"+Q(7,1,11,13,123456,0,0,0,0,0,0,0,0,0,0),INVALID)
            assert work==bytes(1024)
            passed("fresh-workspace-cannot-be-abandoned")
            selected,_=call(session,initial(),WAIT)
            result,work=call(session,abandon(selected),128)
            assert U(result,48)==16 and U(work,120)==MAXIMUM and U(result,112)==1
            passed("unperformed-first-stat-needs-no-descriptor-close")
        with make() as session:
            selected,_=call(session,initial(),WAIT)
            selected,_=call(session,ack(selected,0,stat_bytes()),WAIT)
            selected,_=call(session,ack(selected,0,stat_bytes(True)),WAIT)
            assert U(selected,8)==2
            selected,baseline=call(session,ack(selected,31),WAIT)
            assert U(selected,8)==3 and U(baseline,120)==31
            wire=abandon(selected)
            for at,value,label in ((8,8,"generation"),(16,U(selected,16)+1,"pending-sequence"),(24,12,"context"),
                                    (32,14,"original-master"),(40,123457,"original-pid"),(48,1,"reserved")):
                _,work=call(session,wire[:at]+Q(value)+wire[at+8:],INVALID)
                assert work==baseline
                passed("foreign-parent-selection-refused-"+label)
            previous=selected
            selected,baseline=call(session,wire,WAIT)
            assert U(selected,8)==8 and U(selected,24)==31 and U(baseline,120)==31
            passed("abandon-selects-only-original-owned-descriptor-close")
            _,work=call(session,ack(previous),INVALID)
            assert work==baseline
            passed("abandoned-unperformed-effect-cannot-later-acknowledge")
            result,baseline=call(session,ack(selected),128)
            assert U(result,48)==16 and U(baseline,120)==MAXIMUM
            _,work=call(session,wire,INVALID)
            assert work==baseline
            passed("completed-abandonment-cannot-close-again")
    report=dict(schema="hepta.runtime.ssh-master-control.abandon.v1",status="NATIVE_ABANDON_PASS",build=metadata,
        qualifier=PIN(Path(__file__)),cases=cases,physical_effects_executed=False,
        current_unix_master_transport_qualified=False,public_route_qualified=False,production_activated=False)
    (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status=report["status"],native_synthetic_controls=len(cases),report=PIN(out/"report.json"))))


if __name__=="__main__":
    main()
