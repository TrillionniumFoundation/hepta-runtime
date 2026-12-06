#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare owned HIA observation preparation with real installed original Rust."""

import argparse
import copy
import ctypes
import json
import os
from pathlib import Path
import subprocess

import qualify_admission as admission
from qualify_binding import pack, sha, word
import qualify_controller_release as release
import qualify_controller_role_file as role_file
import qualify_controller_startup as startup
import qualify_native_wire as wire
import qualify_startup_carrier as startup_carrier

PTR,SIZE=ctypes.c_void_p,ctypes.c_uint64
ENTRY_PIN="a8acb7e0c4c86ba85c19b73e85ad80711a59f011d6da705d19af26492f74c3a7"
OBSERVER_PIN="8b9ac5cad1252078f30101a3cab422779814d3a6e407bacdff609d6307212cef"


def payload(row):
    request=row["request"]
    spans=[request[name].encode() for name in ("job_dir","job_id","unit","request_digest")]
    if row["status"]:
        values=(1,0,0,16384,*map(len,spans),63)
    else:
        values=(0,request["stdout_offset"],request["stderr_offset"],request["limit"],*map(len,spans),0)
    return b"HIAJOBQ1"+pack(*values)+b"".join(spans)


def request(row):
    profile=admission.profile(row)
    body=payload(row)
    return b"PJNPQ001"+pack(int(row["pooled"]),len(profile),len(body),0)+profile+body


class Native:
    def __init__(self,images,library,cell):
        self.images=images
        self.release=release.Native(images,library,cell)
        self.run=library.runtime_observation_prepare_native
        self.run.argtypes=[PTR,PTR,PTR,SIZE,PTR,SIZE,PTR,PTR,SIZE,PTR]
        self.run.restype=ctypes.c_uint32
        self.functions=(PTR*7)(*(images[name]._address for name in (
            "observation_prepare","admission","native_wire","controller_release","capture","sha256","errno")))

    def invoke(self,row,capacity=131072):
        raw=request(row)
        source=ctypes.create_string_buffer(raw,len(raw))
        output=ctypes.create_string_buffer(capacity)
        ctypes.memset(ctypes.addressof(output),0xA5,capacity)
        view,used=release.View(),SIZE()
        events=(SIZE*(128*4))()
        code=self.run(ctypes.addressof(self.functions),self.release.cache,ctypes.addressof(source),len(raw),
                      ctypes.addressof(output),capacity,ctypes.addressof(view),
                      ctypes.addressof(events),128,ctypes.addressof(used))
        assert source.raw==raw and used.value<=128
        trace=[list(events[i*4:i*4+4]) for i in range(used.value)]
        if code in (startup.SHORT,startup.INVALID):
            assert output.raw==b"\xa5"*capacity and not view.address
            return {"boundary":hex(code)},None,trace
        assert 64<=code<=capacity,(hex(code),trace)
        assert output.raw[code:]==b"\xa5"*(capacity-code)
        frame=output.raw[:code]
        assert frame[:8]==b"PJNPR001"
        status,command,header,body,image,epoch,role=(word(frame,n) for n in range(8,64,8))
        if status:
            assert status==1 and (command,header,image,epoch,role)==(0,0,0,0,0) and body==code-64
            assert not view.address
            return {"error":frame[64:].decode()},None,trace
        assert header==96 and role==2 and code==64+command+header+body
        assert (view.size,view.epoch,view.role)==(image,epoch,role) and release.readonly(view.address,view.size)
        cmd=frame[64:64+command]
        head=frame[64+command:160+command]
        data=frame[160+command:]
        shared=ctypes.string_at(view.address,view.size)
        result=dict(command=cmd.decode(),header=head.hex(),payload=data.hex(),
                    image_bytes=image,image_sha256=sha(shared),wire_sha256=sha(head+shared+data))
        return result,(head,view,data),trace

    def close(self):
        self.release.close()


def direct_delivery(native,row):
    raw=request(row)
    with startup.Guarded(64) as output,startup.Guarded(8) as tiny:
        image=native.images["observation_prepare"]
        assert startup.native_call(image,raw,output,tiny)==startup.GROW
        need=word(output.read(32),16)
        with startup.Guarded(need) as work:
            phases=[]
            for _ in range(32):
                ctypes.memset(output.address,0xA5,output.size)
                code=startup.native_call(image,raw,output,work)
                if code!=startup.CALL:
                    assert code==startup.SHORT and output.read(output.size)==b"\xa5"*output.size
                    break
                frame=(SIZE*12).from_address(work.address+256)
                assert work.read(8,256)==b"PJNPX001"
                phase,source,count,dest,cap=frame[2:7]
                body=work.read(count,source)
                extent=epoch=0
                if phase==2:
                    assert body[:8]==b"PJNCQ001"
                    action,role=word(body,8),word(body,16)
                    expected=body[24:].decode() if action==3 else None
                    result,reply,events,view=native.release.invoke(action,role,expected)
                    assert "boundary" not in result
                    code=len(reply)
                    extent,epoch=view.size,view.epoch
                else:
                    with startup.Guarded(cap) as child_out,startup.Guarded(128) as scratch:
                        name="admission" if phase==1 else "native_wire"
                        code=startup.native_call(native.images[name],body,child_out,scratch)
                        assert code<=cap
                        reply=child_out.read(code)
                ctypes.memmove(work.address+dest,reply,len(reply))
                frame[0]=int.from_bytes(b"PJNPA001","little")
                frame[8],frame[9],frame[10],frame[11]=code,len(reply),extent,epoch
                phases.append(phase)
            else:
                raise AssertionError("preparation did not retain final delivery")
            assert phases==[item for _ in range(11) for item in (1,2)]+[1,3]
            required=64+word(work.read(160),152)+96+len(payload(row))
            with startup.Guarded(required-1) as short,startup.Guarded(required) as exact:
                ctypes.memset(short.address,0xA5,short.size)
                assert startup.native_call(image,raw,short,work)==startup.SHORT
                assert short.read(short.size)==b"\xa5"*short.size
                assert startup.native_call(image,raw,exact,work)==required
                completed=exact.read(required)
                ctypes.memset(exact.address,0xA5,exact.size)
                assert startup.native_call(image,raw,exact,work)==startup.INVALID
                assert exact.read(exact.size)==b"\xa5"*exact.size
            return dict(child_calls=len(phases),retained_short_outputs=2,exact_output=required,
                        complete_frame_sha256=sha(completed),terminal_replay_refused=True)


def physical_output(segments,command,direct,body,output,label,status):
    header,image,payload_bytes=segments
    assert payload_bytes==body and len(header)==96
    captured=ctypes.string_at(image.address,image.size)
    env={"PATH":"","LC_ALL":"C"}
    child=subprocess.run(["/bin/sh","-c","exec "+command],input=header+captured+body,
                         capture_output=True,env=env,timeout=10 if status else 15)
    owner=subprocess.run([str(direct)],input=body,capture_output=True,env=env,
                         timeout=10 if status else 15)
    assert (child.returncode,child.stdout,child.stderr)==(0,owner.stdout,b""),(label,child)
    assert owner.returncode==0 and not owner.stderr
    result=json.loads(child.stdout)
    assert result["job_id"]=="owned-01"
    if status:
        assert result["state"]=="owner_unknown" and result["status_authoritative"] is False
        assert result["automatic_retry"] is False
    else:
        for stream,start,raw in (("stdout",5,b"efgh"),("stderr",2,b"2345")):
            value=result[stream]
            assert (value["offset"],value["next_offset"],value["eof"],value["bytes_hex"])==(
                start,start+len(raw),False,raw.hex())
    (output/(label+".stdout")).write_bytes(child.stdout)
    return dict(case=label,stdout_sha256=sha(child.stdout),exit=child.returncode,
                native_image_sha256=sha(captured),typed_native_entry=True,status=status,
                public_ssh_transport_qualified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build","physical-stage","fresh-observers","output"):
        p.add_argument("--"+name,type=Path,required=True)
    args=p.parse_args()
    args.output.mkdir()
    source=args.runtime/"authoring/public_process_v1"
    files=[source/name for name in ("controller_startup_carrier.c","controller_startup_bridge.S",
        "controller_role_file_bridge.S","controller_release_carrier.c","observation_capture_bridge.S",
        "observation_prepare_carrier.c")]
    pins={file.name:sha(file.read_bytes()) for file in files}
    library=args.output/"observation-prepare-native.so"
    command=["cc","-shared","-fPIC","-pthread","-Wl,-z,noexecstack","-Wall","-Wextra","-Werror",
             "-o",str(library),*map(str,files)]
    subprocess.run(command,check=True)
    composition=json.loads((source/"staged/public_process_controller_startup_v1_composition.json").read_bytes())
    catalog=(args.runtime/"src/mcp/hia_tool_catalog.json").read_bytes()
    runner=startup_carrier.Carrier(args.runtime,args.build,library,composition,catalog)
    oracle,original_source=release.build_oracle(args.runtime,args.output,composition["runtime_references"],
                                               preparation=True)
    elf=role_file.executable(args.output)
    cell=PTR()
    native=Native(runner.images,runner.library,cell)
    before=set(os.listdir("/proc/self/fd"))
    owner=old=None
    cases=[]
    physical=[]
    try:
        root=args.output/"controller"
        roles=startup.make_release(root,runner.names,catalog,elf,26)
        products={}
        fresh=json.loads((args.fresh_observers/"CONSTRUCTION.json").read_bytes())
        assert fresh["status"]=="PASS" and fresh["actual_original_native_packers"]
        assert fresh["construction_sha256"]==sha((args.build/"CONSTRUCTION.json").read_bytes())
        for name in release.capture.NAMES:
            path=(args.fresh_observers if name in ("hia-job-entry","hia-job-observation") else args.physical_stage)/name
            raw=path.read_bytes()
            assert raw[:5]==b"\x7fELF\x02"
            if name=="hia-job-entry":
                assert sha(raw)==ENTRY_PIN
            if name=="hia-job-observation":
                assert sha(raw)==OBSERVER_PIN
            (root/name).write_bytes(raw)
            roles[name]=sha(raw)
            products[name]=dict(source=str(path),bytes=len(raw),sha256=sha(raw))
        manifest=root/runner.names[0]
        pin=startup.write_manifest(manifest,roles)
        owner,state,_=runner.invoke(manifest,pin,cell)
        assert owner is not None and state["version"]==26
        old=release.Oracle(oracle,manifest,pin)
        remote=args.output/"remote's entry"
        remote.mkdir()
        entry=remote/"hia-job-entry"
        entry.write_bytes((args.fresh_observers/entry.name).read_bytes())
        entry.chmod(0o500)
        direct=remote/"hia-job-observation"
        direct.write_bytes((args.fresh_observers/direct.name).read_bytes())
        direct.chmod(0o500)
        for name in release.capture.NAMES:
            replacement=root/(name+".replacement")
            replacement.write_bytes(b"not the admitted release image")
            replacement.replace(root/name)
        job=args.output/"state/jobs/owned-01"
        job.mkdir(parents=True,mode=0o700)
        (job/"request.json").write_text(json.dumps(dict(job_id="owned-01",job_dir=str(job),unit="unit",
             request_digest="ab"*32,launch_nonce="1"*32,terminal_publication_protocol=1)))
        (job/"launch.json").write_text('{"backend":"detached","unit":"unit"}')
        (job/"stdout.log").write_bytes(b"abcd\nefgh\n")
        (job/"stderr.log").write_bytes(b"01234567")
        for file in job.iterdir():
            file.chmod(0o600)

        def row(label,status=False,pooled=False,**kw):
            value=wire.row(label,status=status,pooled=pooled,job_dir=str(job),**kw)
            value.update(admission.fixture(label,prepare=True))
            value.update(prepare_wire=True,status=status,pooled=pooled)
            for field,name in zip(admission.FIELDS,admission.ROLES,strict=True):
                value["configured"][field]=dict(path=str(remote/name),pin=roles[name])
            if not status:
                value["request"].update(stdout_offset=5,stderr_offset=2,limit=4)
            return value

        first=row("initial")
        shortage,_,effects=native.invoke(first,63)
        assert shortage=={"boundary":hex(startup.SHORT)} and not effects
        # A C call owns one preparation only; its short result is rolled back,
        # while already successful immutable capture entries stay process-owned.
        shortage,_,effects=native.invoke(first,64)
        assert shortage=={"boundary":hex(startup.SHORT)}
        assert sum(event[3] for event in effects)==25
        for pooled in (False,True):
            for status in (False,True):
                value=row(f"physical-{pooled}-{status}",status,pooled)
                expected=old.ask(value)
                actual,segments,effects=native.invoke(value)
                assert actual==expected,(value["case"],actual,expected)
                assert all(event[3]==0 for event in effects)
                assert [event[1] for event in effects]==[item for _ in range(11) for item in (1,2)]+[1,3]
                cases.append(dict(case=value["case"],wire_sha256=actual["wire_sha256"],effects=effects))
                physical.append(physical_output(segments,actual["command"],direct,payload(value),
                                                args.output,value["case"],status))
        for path in ("/with spaces/hia-job-entry","/☕/é'$d/hia-job-entry","/"+"'"*4077+"/hia-job-entry"):
            for pooled in (False,True):
                for delta in (-1,0,1):
                    value=row(f"pool-bound-{len(path)}-{pooled}-{delta}",False,pooled)
                    value["configured"]["entry"]["path"]=path
                    quoted=len(path.encode())+path.count("'")*4+2
                    other=sum(len(value["request"][key].encode()) for key in ("job_id","unit","request_digest"))
                    length=65536-quoted-96-80-other+delta
                    value["request"]["job_dir"]="/"+"a"*(length-1)
                    expected=old.ask(value)
                    actual,_,effects=native.invoke(value)
                    assert actual==expected,(value["case"],actual,expected)
                    cases.append(dict(case=value["case"],result=actual.get("error") or actual["wire_sha256"],
                                      original_match=True,physical_file_effects=sum(e[3] for e in effects)))
        for label,change in (
            ("missing-profile",lambda x:x.update(configured=None)),
            ("other-platform",lambda x:x.update(linux=False)),
            ("last-pin",lambda x:x["configured"]["launcher"].update(pin="f"*64)),
            ("invalid-last-path",lambda x:x["configured"]["launcher"].update(path="relative")),
        ):
            value=row(label)
            change(value)
            expected=old.ask(value)
            actual,_,effects=native.invoke(value)
            assert actual==expected and "error" in actual,(label,actual,expected)
            assert all(event[3]==0 for event in effects)
            cases.append(dict(case=label,error=actual["error"],effects=effects))
        delivery=direct_delivery(native,first)
    finally:
        if old:
            old.close()
        native.close()
        if owner:
            runner.retire(owner,cell)
        runner.close()
    assert set(os.listdir("/proc/self/fd"))==before
    assert pins=={file.name:sha(file.read_bytes()) for file in files}
    result=dict(status="PASS",cases=cases,physical=physical,retained_hia_delivery=delivery,
        private_carrier_short_rolls_back_request=True,shared_role_cache_survives_request_short=True,
        compiler_construction_sha256=sha((args.build/"CONSTRUCTION.json").read_bytes()),
        prepare_composition_sha256=sha((source/"staged/public_process_observation_prepare_v1_composition.json").read_bytes()),
        native_carrier_sha256=sha(library.read_bytes()),carrier_sources=pins,
        original_source_sha256=original_source,original_rust_elf_sha256=sha(oracle.read_bytes()),
        oracle_cargo_toml_sha256=sha((args.output/"oracle/Cargo.toml").read_bytes()),
        oracle_cargo_lock_sha256=sha((args.output/"oracle/Cargo.lock").read_bytes()),
        physical_products=products,fresh_native_observers=fresh,physical_products_are_component_evidence=True,
        no_descriptor_leak=True,public_route_qualified=False,whole_release_qualified=False,
        absolute_deadline_owner="unchanged enclosing public transport")
    (args.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(f"PASS: {len(cases)} installed preparation comparisons, {len(physical)} real typed entry observations",flush=True)


if __name__=="__main__":
    main()
