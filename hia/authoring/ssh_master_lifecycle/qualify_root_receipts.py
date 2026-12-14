#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run explicit synthetic syscall receipts through the actual native root owner."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, offset=0: struct.unpack_from("<Q", raw, offset)[0]
WAIT, INVALID, MAXIMUM = 0xFFFFFFDF, 0xFFFFFFFF, (1 << 64) - 1


def request(operation=0, parent=b"/tmp", generation=7, context=11, root=13):
    if operation:
        parent = b""
    return b"HSMRQ001" + Q(operation,generation,context,root,1000,len(parent),0,0,0,0,0,0,0,0,0) + parent


def stat_bytes(device=3, inode=55, mode=0o40700, uid=1000, links=2):
    raw = bytearray(144)
    raw[:24] = Q(device,inode,links)
    struct.pack_into("<II",raw,24,mode,uid)
    return bytes(raw)


def ack(effect, value=0, payload=b""):
    return b"HSMRA001" + Q(7,U(effect,16),U(effect,8),value&MAXIMUM,len(payload),0,0,0,0,0,0,0,0,0,0) + payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True,exist_ok=False)
    metadata = json.loads((build/"BUILD.json").read_bytes())
    member = metadata["members"]["root"]
    sys.path.insert(0,str(root/"scripts"))
    from hia_native_loader import NativeModule
    cases=[]

    def passed(name):
        cases.append(dict(name=name,passed=True,synthetic_receipts=True,physical_effects_executed=False))

    def call(session,frame,code):
        returned,raw,workspace=session.invoke_raw(frame)
        if code==160:
            assert returned==128+U(raw,88)+U(raw,96) and raw[:8]==b"HSMRR001",(returned,raw.hex())
        else:
            assert returned==code,(returned,code,raw.hex())
        return raw,workspace

    def effect(session,frame,kind):
        raw,workspace=call(session,frame,WAIT)
        assert raw[:8]==b"HSMRE001" and U(raw,8)==kind
        return raw,workspace

    def entropy(session):
        selected,_=effect(session,request(),1)
        selected,_=effect(session,ack(selected,37),2)
        selected,_=effect(session,ack(selected,0,stat_bytes(mode=0o40755)),3)
        assert selected[64:64+U(selected,40)]==b"/proc/self/fd/37\0"
        selected,_=effect(session,ack(selected,4,b"/tmp"),4)
        assert U(selected,24)==37
        selected,_=effect(session,ack(selected),5)
        return selected

    def mkdir(session):
        selected=entropy(session)
        selected,_=effect(session,ack(selected,8,bytes(range(1,9))),6)
        assert selected[64:64+U(selected,40)]==b"/tmp/hs-0102030405060708\0" and U(selected,32)==0o700
        return selected

    with NativeModule(member["manifest_path"],manifest_sha256=member["manifest"]["sha256"]) as module:
        make=lambda:module.session(output_capacity=4224,workspace_capacity=8192)
        for arguments in (dict(parent=b""),dict(parent=b"/t\0mp"),dict(generation=0),dict(context=0),dict(root=0)):
            with make() as session:
                _,workspace=call(session,request(**arguments),INVALID)
                assert workspace==bytes(8192)
            passed("invalid-initial-"+str(arguments))
        with make() as session:
            selected,baseline=effect(session,request(),1)
            receipt=ack(selected,37)
            for at,value,label in ((8,8,"generation"),(16,2,"sequence"),(24,2,"effect"),(32,1<<31,"fd-range"),(48,1,"reserved")):
                _,workspace=call(session,receipt[:at]+Q(value)+receipt[at+8:],INVALID)
                assert workspace==baseline
                passed("stale-or-malformed-"+label)
            _,workspace=call(session,request(1),INVALID)
            assert workspace==baseline
            passed("remove-cannot-discard-pending-open")
        with make() as session:
            selected=entropy(session)
            selected,_=effect(session,ack(selected,-4),5)
            selected,_=effect(session,ack(selected,3,b"\x01\x02\x03"),5)
            assert U(selected,24)==5
            selected,_=effect(session,ack(selected,5,b"\x04\x05\x06\x07\x08"),6)
            assert selected[64:64+U(selected,40)]==b"/tmp/hs-0102030405060708\0"
            result,baseline=call(session,ack(selected,-17),160)
            assert U(result,48)==4 and U(result,56)==17 and U(result,64)==0 and U(result,104)==0
            _,workspace=call(session,request(1),INVALID)
            assert workspace==baseline
            passed("partial-original-entropy-and-collision-never-delete-existing-directory")
        with make() as session:
            selected=entropy(session)
            result,_=call(session,ack(selected,0),160)
            assert U(result,48)==3 and U(result,56)==5 and U(result,64)==0
            passed("zero-entropy-does-not-create-directory")
        with make() as session:
            selected=mkdir(session)
            selected,_=effect(session,ack(selected),7)
            result,baseline=call(session,ack(selected,-5),160)
            assert U(result,48)==5 and U(result,56)==5 and U(result,64)==1
            assert U(result,72)==U(result,80)==0
            _,workspace=call(session,request(1),INVALID)
            assert workspace==baseline
            passed("created-but-unconfirmed-inode-retains-custody-without-deletion")
        for mode in (0o40705,0o40700):
            with make() as session:
                selected=mkdir(session)
                selected,_=effect(session,ack(selected),7)
                selected,_=effect(session,ack(selected,0,stat_bytes()),7)
                selected,_=effect(session,ack(selected,0,stat_bytes(inode=56)),7)
                if mode==0o40705:
                    result,_=call(session,ack(selected,0,stat_bytes(mode=mode)),160)
                    assert U(result,48)==6 and U(result,104)==1 and U(result,64)==2
                    passed("verification-and-cleanup-errors-both-retained")
                else:
                    selected,_=effect(session,ack(selected,0,stat_bytes()),7)
                    selected,_=effect(session,ack(selected,-2),9)
                    result,_=call(session,ack(selected),160)
                    assert U(result,48)==6 and U(result,104)==0 and U(result,64)==3 and U(result,8)==1
                    passed("successful-original-cleanup-preserves-primary-verification-error")
        with make() as session:
            selected,_=effect(session,request(),1)
            selected,_=effect(session,ack(selected,37),2)
            selected,_=effect(session,ack(selected,0,stat_bytes()),3)
            selected,_=effect(session,ack(selected,69,b"/"+b"x"*68),4)
            assert U(selected,24)==37
            result,_=call(session,ack(selected),160)
            assert U(result,48)==2 and U(result,64)==0
            passed("publication-bound-failure-closes-original-canonicalization-descriptor")
        with make() as session:
            selected=mkdir(session)
            selected,_=effect(session,ack(selected),7)
            selected,_=effect(session,ack(selected,0,stat_bytes()),7)
            result,baseline=call(session,ack(selected,0,stat_bytes()),160)
            assert U(result,64)==2 and U(result,8)==0
            for arguments in (dict(generation=8),dict(context=12),dict(root=14)):
                _,workspace=call(session,request(1,**arguments),INVALID)
                assert workspace==baseline
                passed("foreign-remove-"+str(arguments))
            selected,_=effect(session,request(1),7)
            selected,_=effect(session,ack(selected,0,stat_bytes()),7)
            selected,_=effect(session,ack(selected,0,stat_bytes(mode=0o140600,inode=56,links=1)),8)
            result,_=call(session,ack(selected,-13),160)
            assert U(result,104)==4 and U(result,112)==13 and U(result,64)==2
            passed("socket-unlink-error-retains-original-directory")
    report=dict(schema="hepta.runtime.ssh-master-root.receipts.v1",status="NATIVE_ROOT_RECEIPTS_PASS",
        build=metadata,qualifier=PIN(Path(__file__)),cases=cases,physical_effects_executed=False,
        current_unix_master_transport_qualified=False,public_route_qualified=False,production_activated=False)
    (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status=report["status"],native_synthetic_controls=len(cases),report=PIN(out/"report.json"))))


if __name__=="__main__":
    main()
