#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Full original direct system/Python status versus actual HIA/helper loops.

Actual original startup and immutable initial environment capabilities select
sealed helper products. Original status_record, all helper bodies and complete
SSH command/serde/deadline methods execute in the fixed Rust oracle. Capture and
monotonic observations are explicit controlled endpoints, not an installed SSH
or public dispatcher qualification. Public wait=0 and private internal waits are
reported separately. Existing native and isolated leaf qualifications stay intact.
"""
import argparse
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
P="authoring/public_process_v1/"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    fields=("runtime","hepta","cold","source","status-source","operation-source","helper-source","status5-source",
        "status-gate-source","read-gate-source","read-carrier-source","build","operation-build","helper-build",
        "original","physical","products","worker","receipt","output")
    for name in fields:parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name in fields:
        if name!="output":setattr(a,name.replace("-","_"),getattr(a,name.replace("-","_")).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    (a.output/"fixtures").mkdir();started=time.monotonic();images={};native=None;original=None;installed=None;carrier=None
    report=dict(schema="hepta.runtime.legacy-status.complete-direct-loop.v1",status="FAIL",public_route_qualified=False,
        actual_SSH_qualified=False,pool_routes_qualified=False,whole_runtime_qualified=False,
        initial_environment_only=True,private_capture_and_monotonic_endpoints=True,
        original_isolated_fixture_qualification_reclaimed=False)
    path=a.status5_source/"status_helpers_native_support.py";raw=path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("legacy_status_complete_guard");support.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        assert os.sysconf("SC_PAGE_SIZE")==4096 and struct.calcsize("P")==8
        assert not {k:v for k,v in os.environ.items() if k.startswith("HIA_LOCAL_MCP_")}
        for key in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):assert not os.environ.get(key),key
        guard.capture(path);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True));guard.tree(a.source)
        path=a.source/"legacy_status_native_support.py"
        api=support.module("legacy_status_complete_transports",path,guard.capture(path))
        compiler,images,image_bytes,construction,build_reports,loader,binary,rust,physical,old,read,scope=api.admission(a,guard,support)
        products=json.loads(guard.capture(a.products/"RESULT.json"));assert products["status"]=="PASS" and products["terminal_inputs_rechecked"] is True
        for name,row in products["inputs"].items():guard.capture(Path(name),{k:row[k] for k in ("bytes","sha256")})
        worker=guard.capture(a.worker,dict(bytes=396305,sha256="f06e77cc0afb83436a019bcc45254f35e860e5bd1f327f3494ad8435722aa475"))
        receipt=guard.capture(a.receipt,dict(bytes=155825,sha256="7d3bae4e8aa99116805101e34fd99f18a6a5f4dd87a0452bf218bdd8c9d16b0a"))
        libraries,fixture,structural=api.libraries(a,guard,commands,support,construction)
        startup,carrier,startup_proof,_=support.original_startup(a,guard,images["status"],libraries["controlled"])
        library=carrier.library
        clock_library=ctypes.CDLL(str(libraries["clock"]))
        anchor=api.Buffer(32,bytes(32))
        assert api.bind(library,"legacy_helpers_test_anchor_init",[api.PTR],api.U64)(anchor.address)==0
        original_class,process_proof=api.original_class(a,guard,support)
        pure=read.Pure(images["operation"],scope,support);frames=api.Frames(a,guard,support,pure)
        mapping_path=a.status5_source/"qualify_observation_status_helpers_native.py"
        mapping_raw=guard.capture(mapping_path)
        assert support.pin(mapping_raw)["sha256"]=="401c1fd70c64828a11e4e4598f84d1748d2dde7d17ce891250158bb23ef80bc1"
        mapping=support.module("legacy_status_actual_loaded_mappings",mapping_path,
            support.selected_source(mapping_raw.decode(),("mapped_libraries",)),dict(Path=Path,ctypes=ctypes,pin=support.pin))
        flattened={group+"_"+key:image for group,members in images.items() for key,image in members.items()}
        flattened_construction=dict(components={group+"_"+key:row for group,value in construction.items() for key,row in value["components"].items()})
        mappings=mapping.mapped_libraries(guard,flattened,flattened_construction)
        encode_path=a.runtime/(T+"qualify_terminal.py")
        encoder=support.module("legacy_status_original_json_fixture_encode",encode_path,
            support.selected_source(guard.capture(encode_path).decode(),("encode",)),dict(json=json))
        fixtures={};fixture_sources={}
        for role in ("schedule","terminal","lifecycle"):
            path=a.runtime/(T+"qualify_"+role+".py");raw=guard.capture(path)
            selected=support.selected_source(raw.decode(),("fixtures",))
            module=support.module("legacy_status_original_"+role+"_fixtures",path,selected,
                dict(json=json,hashlib=hashlib,encode=encoder.encode))
            rows=list(module.fixtures(a.physical));fixtures[role]=rows
            fixture_sources[role]=dict(full_source=support.pin(raw),complete_function=support.pin(selected.encode()),rows=len(rows))
            commands.evidence(role+"-complete-original-fixtures.json",json.dumps(rows,ensure_ascii=True,sort_keys=True).encode())
        paths=[b"HIA_LOCAL_MCP_JOB_"+name+b"_IMAGE" for name in (b"POLL",b"WITNESS",b"TERMINAL",b"LIFECYCLE")]
        pins=[b"HIA_LOCAL_MCP_JOB_"+name+b"_SHA256" for name in (b"POLL",b"WITNESS",b"TERMINAL",b"LIFECYCLE")]
        request_source=guard.capture(a.runtime/"src/mcp/hia_request_prepare.rs")
        assert all(key in request_source for key in paths+pins)
        base=dict(host="local",target="user@target",root="/bound/status-fixture",job="observation-01",
            job_dir="/bound/status-fixture/jobs/observation-01",unit="dbus.service",digest="a"*64,
            key="hia-agent-"+"0123456789abcdef"*4,wait=0,route=5,mode="operator")
        def sample(raw='{"state":"succeeded"}',age="0",**extra):return dict(raw=raw,age=age,**extra)
        def ordinary(label,**extra):return dict(base,case=label,samples=[sample()],**extra)
        def normalized(row):
            value=dict(row);values=[]
            for old_sample in value["samples"]:
                current=dict(old_sample)
                if "error" in current and isinstance(current["error"],str):
                    # Preserve the original error bytes as real stderr, then let
                    # both complete SSH bodies apply their original context.
                    current=dict(raw="",age="0",wait_status=256,error=list(current["error"].encode()))
                    value["isolated_snapshot_error_rebound_as_real_exit_stderr"]=True
                values.append(current)
            value["samples"]=values;return value
        full=[]
        for role in ("terminal","lifecycle"):
            for row in fixtures[role]:
                full.append(dict(base,case=role+"/"+row["case"],job=row["job"],samples=[sample(row["raw"])],source_fixture=row))
        excluded=[]
        for row in fixtures["schedule"]:
            if "fault" in row or "preflight_failure" in row:
                excluded.append(dict(case=row["case"],scope="original isolated child/pre-admission injection retained in complete inventory"));continue
            full.append(normalized(dict(base,case="schedule/"+row["case"],key=row["key"],wait=row["wait"],
                samples=row["samples"],source_fixture=row,
                selection_scope="actual installed version 26; isolated arbitrary capability mask is not claimed")))
        for name in ("running-owner","terminal-before-witness","terminal-witness-next-process"):
            full.append(dict(base,case="physical/"+name,samples=[sample(guard.capture(a.physical/(name+".native.stdout")).decode())]))
        for key in (None,"", "wrong", "x\0y", "界☕", "x"*65536):
            full.append(dict(base,key=key,case="key-"+str(len(full)),samples=[sample()]))
        full.extend((dict(base,case="actual-two-iterations",wait=1,samples=[sample('{"state":"running","kept":[1,true,null]}',"999999999"),
                    sample('{"state":"running","kept":[1,true,null]}',"1001000000")]),
                    dict(base,case="empty-JSON",samples=[sample("")]),
                    dict(base,case="trailing-JSON",samples=[sample('{"state":"succeeded"}x')]),
                    dict(base,case="nonzero-stderr",samples=[sample("",wait_status=256,error=list(b"original unavailable\n"))])))
        groups=[dict(label="installed-v26-full-Python",version=26,roles=(),rows=full)]
        system=[]
        for row in fixtures["schedule"]:
            if "fault" in row or "preflight_failure" in row:continue
            system.append(normalized(dict(base,case="system/"+row["case"],route=4,mode="isolated",key=row["key"],wait=row["wait"],samples=row["samples"])))
        groups.append(dict(label="installed-v26-system-scheduler",version=26,roles=(),rows=system))
        for roles in range(16):
            for route in (4,5):
                rows=[dict(base,route=route,mode="isolated" if route==4 else "operator",case="env-mask-normal",samples=[sample()]),
                    dict(base,route=route,mode="isolated" if route==4 else "operator",case="env-mask-loop",wait=1,
                        samples=[sample('{"state":"running"}',"999999999"),sample('{"state":"running"}',"1001000000")]),
                    dict(base,route=route,mode="isolated" if route==4 else "operator",key="wrong",case="env-mask-key-inert",wait=31,samples=[sample()])]
                groups.append(dict(label=f"env-{roles}-route-{route}",version=0,roles=tuple(i for i in range(4) if roles&(1<<i)),rows=rows))
        for version in (1,2,3,4,7,11,16,18,19,20,21,22,23,24,25):
            groups.append(dict(label="installed-version-"+str(version),version=version,roles=(),rows=[
                ordinary("version-ordinary"),dict(base,case="version-raw-receipt",samples=[sample(guard.capture(a.physical/"terminal-witness-next-process.native.stdout").decode())])]))
        for shape in ("missing","relative","digest","empty","directory","wrong-digest"):
            for role in range(4):
                groups.append(dict(label=f"admission-{shape}-{role}",version=0,roles=(role,),shape=shape,
                    rows=[ordinary("admission-first"),ordinary("admission-sticky")]))
        group_reports=[];outcomes=[];processes=[];raw_controls=[];native_controls=[]
        report.update(fixture_sources=fixture_sources,isolated_controls_not_reclaimed=excluded,
            construction={key:support.pin(guard.capture(root/"CONSTRUCTION.json")) for key,root in
                (("status",a.build),("operation",a.operation_build),("helpers",a.helper_build))},
            loader=loader,original_rust=support.pin(guard.capture(a.original/"RESULT.json")),original_binary=rust["original"]["binary"],
            structural=structural,startup_projection=startup_proof,original_process_projection=process_proof,
            actual_loaded_libraries=mappings,physical_inputs=support.pin(guard.capture(a.physical/"RESULT.json")))
        def clock_rows(expected):
            values=[];now=1_000_000_000
            for event in expected["events"]:
                if event.get("clock")=="started":now=1_000_000_000;values.append((0,1,0))
                elif event.get("clock")=="elapsed":
                    now=1_000_000_000+int(event["age"]);values.append((0,now//1_000_000_000,now%1_000_000_000))
                elif "sleep" in event:
                    values.append((0,now//1_000_000_000,now%1_000_000_000));now+=100_000_000
                    values.append((0,now//1_000_000_000,now%1_000_000_000))
            return values
        def calls(label):
            return [dict(trace=row["trace"],input=commands.evidence(label+f"-child-{i}.input",row["input"]),
                output=commands.evidence(label+f"-child-{i}.output",row["output"])) for i,row in enumerate(native.evidence)]
        for group_index,group in enumerate(groups):
            root=a.output/"fixtures"/group["label"];root.mkdir();env={};manifest=None;manifest_sha="";cell=api.PTR()
            baseline=set(os.listdir("/proc/self/fd"));sealed={}
            if group["version"]:
                files=startup.make_release(root/"release",carrier.names,carrier.catalog,fixture,group["version"])
                for ordinal,body in ((11,worker),(13,receipt)):
                    if ordinal in startup.logical_roles(group["version"]):
                        (root/"release"/carrier.names[ordinal]).write_bytes(body);files[carrier.names[ordinal]]=support.pin(body)["sha256"]
                manifest=root/"release"/carrier.names[0];manifest_sha=startup.write_manifest(manifest,files,group["version"])
                installed,installed_result,installed_events=carrier.invoke(manifest,manifest_sha,cell)
                assert installed is not None and installed_result["version"]==group["version"]
                for ordinal in startup.logical_roles(group["version"]):
                    if ordinal==1:continue
                    fd,extent=struct.unpack("<2Q",installed.read(16,512+80*ordinal));body=os.pread(fd,extent,0)
                    assert len(body)==extent and support.pin(body)["sha256"]==files[carrier.names[ordinal]];sealed[ordinal]=(fd,body)
            else:installed_result=None;installed_events=[]
            shape=group.get("shape")
            for role in group["roles"]:
                path=root/("role-"+str(role));body=worker
                if shape=="directory":path.mkdir()
                elif shape!="missing":path.write_bytes(b"" if shape=="empty" else body)
                env[paths[role]]=b"relative-helper" if shape=="relative" else os.fsencode(path)
                if shape!="digest":env[pins[role]]=b"0"*64 if shape=="wrong-digest" else hashlib.sha256(body).hexdigest().encode()
                if shape=="missing":guard.absent(path)
            guard.tree(root)
            environment=dict(os.environ)
            for key in paths+pins:environment.pop(key.decode(),None)
            environment.update({key.decode():os.fsdecode(value) for key,value in env.items()})
            native=api.Native(library,images,cell,env,anchor.address)
            original=original_class(binary,manifest,manifest_sha,commands,guard,support,"original-group-"+str(group_index),environment)
            for index,row in enumerate(group["rows"]):
                row=dict(row,job_dir=row["root"].rstrip("/")+"/jobs/"+row["job"])
                label=f"case-{len(outcomes)}";expected,original_evidence=original.invoke(row)
                clocks=clock_rows(expected);native.configure(row,clocks,pending=index%2)
                public=(row["wait"]==0 and index%2==0)
                request=frames.make(row,public=public);request_evidence=commands.evidence(label+".request",request)
                code,raw,waits=native.invoke(request);response=commands.evidence(label+".response",raw)
                actual={"value":raw[32:].decode()} if code==32 and api.word(raw,8)==0 else (
                    {"error":raw[32:].decode()} if code==32 and api.word(raw,8)==1 else {"return_code":code,"raw_hex":raw.hex()})
                detail=dict(case=row["case"],group=group["label"],original=expected["public"],native=actual,
                    original_events=expected["events"],native_events=native.events,source_case=row,
                    transport_clock_calls=native.stats(0),original_transport_clocks=expected["transport_clocks"],
                    clock_rows=clocks,clock_rows_consumed=native.clock_used())
                comparison=commands.evidence(label+".comparison.json",json.dumps(detail,ensure_ascii=True,sort_keys=True).encode())
                child_calls=calls(label)
                command_rows=[commands.evidence(label+f"-transport-{i}.bin",value) for i,value in enumerate(native.command_evidence)]
                assert actual==expected["public"],(group["label"],row["case"],actual,expected["public"])
                assert native.events==expected["events"],(group["label"],row["case"],native.events,expected["events"])
                assert native.stats(0)==expected["transport_clocks"] and native.clock_used()==len(clocks)
                stats=native.finish_case();assert stats[2]==stats[5]==expected["samples"],(row["case"],stats,expected["samples"])
                for fd,body in sealed.values():assert os.pread(fd,len(body),0)==body
                outcomes.append(dict(group=group["label"],case=row["case"],public_wait_zero=public,
                    original=original_evidence,request=request_evidence,response=response,comparison=comparison,
                    actual_children=child_calls,transport_commands=command_rows,transport_counts=stats,pending_polls=waits,
                    full_result_command_stdin_deadline_helper_event_order_equal=True))
                print(json.dumps(dict(group=group_index,case=index,label=row["case"],status="PASS")),flush=True)
            processes.append(original.close());original=None
            native.close();native=None
            for fd,body in sealed.values():assert os.pread(fd,len(body),0)==body
            if installed is not None:carrier.retire(installed,cell);installed=None
            assert set(os.listdir("/proc/self/fd"))==baseline
            group_reports.append(dict(label=group["label"],version=group["version"],actual_environment={k.decode():list(v) for k,v in env.items()},
                installed=installed_result,installed_events=installed_events,rows=len(group["rows"])))
        report.update(groups=group_reports,cases=outcomes,original_processes=processes,
            counts=dict(full_original_Rust_cases=len(outcomes),original_processes=len(processes),
                public_wait_zero_cases=sum(row["public_wait_zero"] for row in outcomes),
                private_internal_wait_cases=sum(not row["public_wait_zero"] for row in outcomes),
                original_complete_leaf_fixture_rows=sum(len(v) for v in fixtures.values()),
                actual_HIA_children=sum(len(row["actual_children"]) for row in outcomes),
                actual_helper_calls=sum(item["trace"]["child"]==8 for row in outcomes for item in row["actual_children"])),
            actual_predecessor_projections=frames.rows,pure_calls=pure.rows)
        control_path=a.source/"legacy_status_native_controls.py"
        controls=support.module("legacy_status_complete_controls",control_path,guard.capture(control_path))
        report["controls"]=controls.run(a,api,support,guard,commands,images,library,libraries,anchor,frames,base)
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        compiler._recheck()
        for group,members in images.items():
            for key,image in members.items():assert ctypes.string_at(image._address,image._size)==image_bytes[group][key]
        assert mapping.mapped_libraries(guard,flattened,flattened_construction)==mappings
        guard.tree(a.output/"fixtures");guard.tree(a.output/"commands");guard.recheck()
        report.update(status="PASS",qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            actual_images_terminal_reread=True,complete_original_cold_admission=True,complete_command_streams_terminal_bound=True)
    except BaseException:
        report["traceback"]=traceback.format_exc();raise
    finally:
        if original is not None:
            try:report["failed_original_cleanup"]=original.close()
            except BaseException:report["original_cleanup_error"]=traceback.format_exc()
        if native is not None:
            try:native.close()
            except BaseException:report["native_cleanup_error"]=traceback.format_exc()
        if installed is not None:
            try:carrier.retire(installed,cell)
            except BaseException:report["startup_cleanup_error"]=traceback.format_exc()
        for group in images.values():
            for image in group.values():image.close()
        report["elapsed_seconds"]=time.monotonic()-started;support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],counts=report.get("counts"),elapsed_seconds=report["elapsed_seconds"])),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
