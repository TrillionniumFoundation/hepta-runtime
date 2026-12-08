#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the complete installed-native status loop with actual helper children.

The snapshot endpoint and test monotonic samples are explicit controlled inputs.
The status owner, its unchanged HIA leaves, installed status5 capability, sealed
worker/raw-receipt products and native helper process owner are actually run.
This component gate does not qualify SSH, pool/environment selection or the
public dispatcher. Original leaf fixture input sets are retained in full; their
legacy routing claims are not transferred to this installed-native loop.
"""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import traceback
from types import ModuleType

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
T="tests/hia_native/public_process_observation/"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","source","build","original","physical","status5-source",
                 "worker","receipt","products","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in ("runtime","hepta","cold","source","build","original","physical","status5_source",
                 "worker","receipt","products"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    (a.output/"observations").mkdir();(a.output/"fixtures").mkdir()
    start=time.monotonic();images={};native=None;original=None;installed=None;carrier=None
    report=dict(schema="hepta.runtime.observation-status-owner-native.v2",status="FAIL",
        public_route_qualified=False,whole_runtime_qualified=False,actual_ssh_qualified=False,
        pool_environment_legacy_selection_qualified=False,controlled_snapshot_endpoint=True,
        controlled_monotonic_sample_domain=True,original_leaf_legacy_qualification_reclaimed=False)
    support_path=a.status5_source/"status_helpers_native_support.py";raw=support_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("status_owner_captured_common");support.__file__=str(support_path)
    exec(compile(raw,str(support_path),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        assert os.sysconf("SC_PAGE_SIZE")==4096 and struct.calcsize("P")==8
        assert not {k:v for k,v in os.environ.items() if k.startswith("HIA_LOCAL_MCP_")}
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):assert not os.environ.get(name),name
        guard.capture(support_path);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        guard.tree(a.source)
        path=a.source/"status_owner_native_support.py"
        api=support.module("status_owner_native_gate_support",path,guard.capture(path))
        compiler,images,image_bytes,construction,loader,binary,rust_build,physical=api.admit(a,guard,support)
        products=json.loads(guard.capture(a.products/"RESULT.json"))
        assert products["status"]=="PASS"
        worker=guard.capture(a.worker,dict(bytes=396305,sha256="f06e77cc0afb83436a019bcc45254f35e860e5bd1f327f3494ad8435722aa475"))
        receipt=guard.capture(a.receipt,dict(bytes=155825,sha256="7d3bae4e8aa99116805101e34fd99f18a6a5f4dd87a0452bf218bdd8c9d16b0a"))
        assert products["terminal_inputs_rechecked"] is True
        assert products["inputs"]
        for name,row in products["inputs"].items():
            guard.capture(Path(name),{key:row[key] for key in ("bytes","sha256")})
        library_paths,fixture,structural=api.libraries(a,guard,commands,support)
        startup,carrier,startup_proof,_=support.original_startup(a,guard,images,library_paths["controlled"])
        library=carrier.library;clock_library=ctypes.CDLL(str(library_paths["clock"]))
        mapped_path=a.status5_source/"qualify_observation_status_helpers_native.py"
        mapped_raw=guard.capture(mapped_path)
        assert hashlib.sha256(mapped_raw).hexdigest()=="401c1fd70c64828a11e4e4598f84d1748d2dde7d17ce891250158bb23ef80bc1"
        mapped_source=support.selected_source(mapped_raw.decode(),("mapped_libraries",))
        mapping=support.module("status_owner_actual_mappings",mapped_path,mapped_source,
            dict(Path=Path,ctypes=ctypes,pin=support.pin))
        report["actual_loaded_libraries"]=mapping.mapped_libraries(guard,images,construction)
        report["mapping_source"]=dict(full_source=support.pin(mapped_raw),
            complete_function=support.pin(mapped_source.encode()))
        pure=api.Pure(images,startup.Guarded)
        # Exact complete fixture functions; importing unrelated gates is not
        # needed and none of their expected outcomes is rewritten here.
        encode_path=a.runtime/(T+"qualify_terminal.py")
        encode_source=support.selected_source(guard.capture(encode_path).decode(),("encode",))
        encoder=support.module("status_owner_original_encode",encode_path,encode_source,dict(json=json))
        fixtures={};fixture_sources={}
        for role in ("schedule","terminal","lifecycle"):
            path=a.runtime/(T+"qualify_"+role+".py");body=guard.capture(path)
            selected=support.selected_source(body.decode(),("fixtures",))
            scope=support.module("status_owner_original_"+role+"_fixtures",path,selected,
                dict(json=json,hashlib=hashlib,encode=encoder.encode))
            rows=list(scope.fixtures(a.physical));fixtures[role]=rows
            fixture_sources[role]=dict(full_source=support.pin(body),complete_fixture_function=support.pin(selected.encode()),
                                      complete_original_rows=len(rows))
            commands.evidence(role+"-complete-original-fixtures.json",json.dumps(rows,ensure_ascii=True,sort_keys=True).encode())
        inputs=[]
        base=dict(job="observation-01",job_dir="/bound/status-fixture/observation-01",unit="dbus.service",digest="a"*64,
                  key="hia-agent-"+"0123456789abcdef"*4,wait=0)
        for role in ("terminal","lifecycle"):
            for row in fixtures[role]:
                inputs.append(dict(base,case=role+"/"+row["case"],job=row["job"],
                    samples=[dict(raw=row["raw"],age="0")],source_fixture=row,
                    original_route_projection="installed-native full loop; original leaf input bytes retained"))
        for row in fixtures["schedule"]:
            # Forged lower-level classifier replies/preflight failures belong
            # to the original isolated scheduler gate. Keep them in the full
            # captured input inventory, then test real carrier failures below.
            if "fault" in row or "preflight_failure" in row:continue
            inputs.append(dict(base,case="schedule/"+row["case"],key=row["key"],wait=row["wait"],
                samples=row["samples"],source_fixture=row,
                original_route_projection="forced installed-native original Rust entry; no legacy route claim"))
        for name in ("running-owner","terminal-before-witness","terminal-witness-next-process"):
            raw=guard.capture(a.physical/(name+".native.stdout")).decode()
            inputs.append(dict(base,case="physical/full-"+name,samples=[dict(raw=raw,age="0")]))
        for key in (None,"", "wrong", "x\0y", "界☕", "x"*65536):
            inputs.append(dict(base,key=key,case="key-current-"+str(len(inputs)),samples=[dict(raw='{"state":"succeeded"}',age="0")]))
        inputs.append(dict(base,case="same-order-real-two-helper-iterations",wait=1,
            samples=[dict(raw='{"state":"running","kept":[1,true,null]}',age="999999999"),
                     dict(raw='{"state":"running","kept":[1,true,null]}',age="1001000000")]))
        inputs.append(dict(base,case="parse-error-from-snapshot",samples=[dict(raw="",age="0")]))
        inputs.append(dict(base,case="snapshot-error-no-retry",samples=[dict(error="exact original snapshot unavailable")]))
        root=a.output/"fixtures/actual-status-products"
        files=startup.make_release(root,carrier.names,carrier.catalog,fixture,26)
        for ordinal,body in ((11,worker),(13,receipt)):
            (root/carrier.names[ordinal]).write_bytes(body);files[carrier.names[ordinal]]=support.pin(body)["sha256"]
        manifest=root/carrier.names[0];manifest_sha=startup.write_manifest(manifest,files,26)
        guard.tree(root)
        baseline=set(os.listdir("/proc/self/fd"))
        cell=api.PTR();installed,install_result,install_events=carrier.invoke(manifest,manifest_sha,cell)
        assert installed is not None and install_result["version"]==26
        sealed={}
        for ordinal in startup.logical_roles(26):
            if ordinal==1:continue
            fd,extent=struct.unpack("<2Q",installed.read(16,512+80*ordinal))
            body=os.pread(fd,extent,0);assert len(body)==extent
            assert support.pin(body)["sha256"]==files[carrier.names[ordinal]]
            sealed[ordinal]=(fd,body)
        native=api.Native(library,images,cell)
        original=api.Original(binary,manifest,manifest_sha,commands,guard,support,"full-original-status")
        report.update(construction=support.pin(guard.capture(a.build/"CONSTRUCTION.json")),loader=loader,
            original_rust=support.pin(guard.capture(a.original/"RESULT.json")),original_binary=rust_build["original"]["binary"],
            actual_installed=install_result,startup_events=install_events,startup_projection=startup_proof,
            structural=structural,fixture_sources=fixture_sources,physical_inputs=support.pin(guard.capture(a.physical/"RESULT.json")))
        outcomes=[]
        def clock_rows(row):
            values=[(0,1,0)]
            for index,sample in enumerate(row["samples"]):
                if "error" in sample:break
                ns=int(sample["age"])+1_000_000_000
                values.append((0,ns//1_000_000_000,ns%1_000_000_000))
                if index+1<len(row["samples"]):
                    values.append((0,ns//1_000_000_000,ns%1_000_000_000));ns+=100_000_000
                    values.append((0,ns//1_000_000_000,ns%1_000_000_000))
            return values
        def wire(row):
            key=(row.get("key") or "").encode()
            parts=[row[name].encode() for name in ("job_dir","job","unit","digest")]
            payload=b"HIAJOBQ1"+api.words(1,0,0,16384,*map(len,parts),63)+b"".join(parts)
            # A private operation endpoint receives this exact, opaque profile.
            # This component does not pretend these three zero words are an
            # independently admitted production profile or SSH capability.
            profile=b"PJBNP001"+api.words(0,0,0);target=b"bound-status-endpoint"
            operation=b"PJONOQ01"+api.words(2,len(target),len(profile),len(payload),0,0,0)+target+profile+payload
            return b"PJSTQ001"+api.words(row["wait"],len(key),len(operation),0,0)+key+operation
        def capture_calls(label):
            result=[]
            for i,call in enumerate(native.evidence):
                result.append(dict(trace=call["trace"],input=commands.evidence(label+f"-child-{i}.input",call["input"]),
                    output=commands.evidence(label+f"-child-{i}.output",call["output"])))
            return result
        for index,row in enumerate(inputs):
            label="case-"+str(index)
            packets=[]
            for sample in row["samples"]:
                status,payload=(1,sample["error"].encode()) if "error" in sample else pure.parse(sample["raw"].encode())
                packets.append(api.message(status,payload))
            expected,original_evidence=original.invoke(row)
            native.configure(packets,clock_rows(row),pending=index%2)
            request=wire(row);request_evidence=commands.evidence(label+".request",request)
            code,raw,waits=native.invoke(request)
            raw_evidence=commands.evidence(label+".response",raw)
            calls=capture_calls(label)
            actual={"value":raw[32:].decode()} if code==32 and api.word(raw,8)==0 else (
                {"error":raw[32:].decode()} if code==32 and api.word(raw,8)==1 else {"return_code":code,"raw_hex":raw.hex()})
            detail=dict(case=row["case"],original=expected["public"],native=actual,
                original_events=expected["events"],native_events=native.events,
                original_samples=expected["samples"],clock_calls=native.clock_used(),pending_polls=waits)
            detail_evidence=commands.evidence(label+".comparison.json",json.dumps(detail,ensure_ascii=True,sort_keys=True).encode())
            assert actual==expected["public"],(index,row["case"],actual,expected["public"])
            assert native.events==expected["events"],(index,row["case"],native.events,expected["events"])
            stats=native.finish_case();assert stats[1]==expected["samples"] and stats[3]==stats[6]==expected["samples"]
            for fd,body in sealed.values():assert os.pread(fd,len(body),0)==body
            outcomes.append(dict(case=row["case"],full_result_and_event_order_equal=True,
                original=original_evidence,request=request_evidence,response=raw_evidence,
                comparison=detail_evidence,actual_hia_children=calls,operation_counts=stats))
            print(json.dumps(dict(case=index,label=row["case"],status="PASS")),flush=True)
        report["cases"]=outcomes
        report["original_process"]=original.close();original=None
        controls_path=a.source/"status_owner_native_controls.py"
        controls=support.module("status_owner_private_controls",controls_path,guard.capture(controls_path))
        report["private_and_physical_controls"]=controls.run(a,api,support,guard,commands,images,startup,carrier,
            native,clock_library,binary,worker,receipt,fixture,wire,base)
        native.close();native=None
        for fd,body in sealed.values():assert os.pread(fd,len(body),0)==body
        carrier.retire(installed,cell);installed=None
        assert set(os.listdir("/proc/self/fd"))==baseline
        report["pure_value_and_diagnostic_calls"]=pure.calls
        report["counts"]=dict(full_original_and_native_cases=len(outcomes),
            original_complete_leaf_fixture_rows=sum(len(x) for x in fixtures.values()),
            actual_hia_children=sum(len(row["actual_hia_children"]) for row in outcomes),
            actual_helper_calls=sum(1 for row in outcomes for item in row["actual_hia_children"] if item["trace"]["child"]==8),
            private_and_physical_controls=len(report["private_and_physical_controls"]))
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        compiler._recheck()
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==image_bytes[name]
        assert mapping.mapped_libraries(guard,images,construction)==report["actual_loaded_libraries"]
        guard.tree(a.output/"commands");guard.tree(a.output/"fixtures");guard.recheck()
        report.update(status="PASS",all_inputs_terminal_reread=True,actual_images_terminal_reread=True,
            qualification_inputs=guard.identities(),complete_original_cold_admission=True)
    except BaseException:
        report["traceback"]=traceback.format_exc();raise
    finally:
        if original is not None:
            try:report["original_process_failure_cleanup"]=original.close()
            except BaseException:report["original_cleanup_error"]=traceback.format_exc()
        if native is not None:
            try:native.close()
            except BaseException:report["native_cleanup_error"]=traceback.format_exc()
        if installed is not None:
            try:carrier.retire(installed,cell)
            except BaseException:report["startup_cleanup_error"]=traceback.format_exc()
        for image in images.values():image.close()
        report["elapsed_seconds"]=time.monotonic()-start
        support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],counts=report.get("counts"),elapsed_seconds=report["elapsed_seconds"])),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
