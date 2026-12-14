#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Seal existing report observations without executing native images or oracles."""
import gzip, hashlib, io, json, os, stat, struct, sys, tarfile
from pathlib import Path

ROOT=Path("/home/qq/hia-source-map-cf09-report")
BASE=Path("/home/qq/hia-source-map-cf09-pipeline/fixtures-v1")
EXT=ROOT/"fixtures-v2"
OUT=ROOT/"publication-v1"
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
SOURCE=dict(bytes=188395,sha256="1e1f0221d2f7ddee2787604f4d82a52e83a99d283ece1a0399cd2e1fb3c2ae9f")
IMAGE=dict(bytes=215076,sha256="521458240b4d08de4dd5c9a5fab8dc437b550e04b021bc22d073aed426ad84e7")
B3=dict(bytes=646696,sha256="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3")
PROBE=dict(bytes=6132,sha256="df241e58a04f2744c6e2addc39134e7173c151e1579095297c3a774425473744")
UP_PROBE=dict(bytes=6132,sha256="816058f0d05f81b82ff8fec3c547831efad8789f2f5d7a2601b6c232ed7003f8")
ORACLE=dict(bytes=39223408,sha256="e45865979897d2b05e8586a29d14f592b03633ba12d5fac66e67ef11395e304e")
FILES=("input.bin","output.bin","workspace.bin","request.json","stdout.log","stderr.log")
FLAGS=("public_route_registered","production_qualified","whole_runtime_replaced","old_stack_removal_qualified")
ERRORS={16:"source-map offset exceeds selected collection",17:"source-map query has more than 256 coincident mappings",
        18:"source-map response exceeds 1 MiB; reduce the selected page"}
NONE=(1<<64)-1
captured={}
archives={}
def require(ok,msg):
    if not ok:raise AssertionError(msg)
def read(path,expected=None):
    require(path.is_file() and not path.is_symlink() and stat.S_ISREG(path.stat().st_mode),"non-regular input: "+str(path))
    raw=path.read_bytes()
    actual=PIN(raw)
    require(path not in captured or captured[path]==actual,"input drift: "+str(path))
    captured[path]=actual
    if expected is not None:require(actual==expected,("input identity",str(path),actual,expected))
    return raw
def u(raw,off):return struct.unpack_from("<Q",raw,off)[0]
def save(name,raw):
    path=OUT/name
    require(path.is_relative_to(OUT),"publication path escape")
    path.parent.mkdir(parents=True,exist_ok=True)
    require(not path.exists(),"publication overwrite: "+name)
    path.write_bytes(raw)
def copy(name,path,expected=None):save(name,read(path,expected))
def document(raw):return json.dumps(raw,sort_keys=True,indent=2).encode()+b"\n"
def scope(record):
    for key in FLAGS:require(record[key] is False,"scope: "+key)
def checked_native(directory,row,image,probe,is_report):
    data=read(directory/"input.bin",row["input"])
    output=read(directory/"output.bin",row["output"])
    work=read(directory/"workspace.bin",row["workspace"])
    request=json.loads(read(directory/"request.json"))
    raw=read(directory/"stdout.log",row["native_receipt"])
    require(read(directory/"stderr.log")==b"","native stderr: "+str(directory))
    receipt=json.loads(raw)
    require(receipt["status"]=="returned" and receipt["abi_status"]==0,"native did not return")
    code=row["code"] if is_report else row["result"]
    require(receipt["core_u32"]==receipt["result_u64"]==code,"native result mismatch")
    for key in ("source_unchanged","readonly_source","sealed_read_execute_image","inaccessible_buffer_boundary_pages"):
        require(receipt[key] is True,"native guard: "+key)
    require(receipt["compiler_qualification_granted"] is False and receipt["production_loader_admitted"] is False,"native production scope")
    require(receipt["forbidden_compiler_modules_loaded"]==[],"compiler modules loaded")
    require(receipt["artifact_sha256"]==image["sha256"] and receipt["runner_sha256"]==probe["sha256"],"native artifact/probe identity")
    require(receipt["input_sha256"]==row["input"]["sha256"] and receipt["input_bytes"]==len(data)
            and receipt["output_sha256"]==row["output"]["sha256"] and receipt["workspace_sha256"]==row["workspace"]["sha256"],"native byte evidence")
    require(receipt["native_elapsed_ns"]==row["native_elapsed_ns"],"native timing evidence")
    require(request["format"]=="flat-x86-64-application-v1"
            and request["source_sha256"]==row["input"]["sha256"] and request["image_sha256"]==image["sha256"]
            and request["capacity"]==len(output) and request["workspace_size"]==len(work),"native request metadata")
    if is_report:
        require(receipt["profile"]==dict(kind="application-component-diagnostic",maximum_source_bytes=64<<20,
            maximum_output_bytes=(1<<20)+32,maximum_workspace_bytes=8192,address_bytes=256<<20,cpu_seconds=10),"report profile differs")
        if code:require(output==b"\xa5"*len(output),"report error wrote output")
        else:
            require(output[:8]==b"HSRJ0001" and u(output,8)==1 and u(output,24)==0,"report output frame")
            extent=32+u(output,16)
            require(extent<=len(output) and extent<=1048608,"report extent")
            require(output[extent:]==b"\xa5"*(len(output)-extent),"report success tail")
    else:
        extent=row["extent"]
        require(0<=extent<=len(output) and output[extent:]==b"\xa5"*(len(output)-extent),"upstream native tail")
    return output
def tar(name,entries):
    require(len(entries)==len(set(entries)),"duplicate archive names")
    records={}
    path=OUT/name
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as raw:
      with gzip.GzipFile(filename="",mode="wb",fileobj=raw,mtime=0,compresslevel=9) as zipped:
       with tarfile.open(fileobj=zipped,mode="w|",format=tarfile.PAX_FORMAT) as archive:
        for member,source in sorted(entries.items()):
            require(not member.startswith("/") and ".." not in Path(member).parts,"archive path escape")
            data=read(source)
            info=tarfile.TarInfo(member)
            info.size=len(data);info.mode=0o644;info.uid=info.gid=0;info.uname=info.gname="";info.mtime=0
            archive.addfile(info,io.BytesIO(data))
            records[member]=PIN(data)
    archives[name]=dict(archive=PIN(path.read_bytes()),files=len(records),
        expanded_bytes=sum(x["bytes"] for x in records.values()),members=records)
    print(json.dumps({"archive":name,"files":len(records),"expanded_bytes":archives[name]["expanded_bytes"],
                      "compressed":archives[name]["archive"]}),flush=True)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"isolated Python required")
    require(not OUT.exists(),"fresh publication directory required")
    OUT.mkdir()
    files={
      "README.md":ROOT/"README.md","report.pseudo":ROOT/"report.pseudo","author_report.py":ROOT/"author_report.py",
      "build_report.py":ROOT/"build_report.py","application_probe.py":ROOT/"application_probe.py",
      "qualify_report.py":ROOT/"qualify_report.py","private_report_controls.py":ROOT/"private_report_controls.py",
      "reproduce_report.py":ROOT/"reproduce_report.py","HEPTA_INPUTS.json":ROOT/"HEPTA_INPUTS.json",
      "source_map_report_v1.hepta":ROOT/"authored-v3/source_map_report_v1.hepta",
      "COMPOSITION.json":ROOT/"authored-v3/COMPOSITION.json",
      "composed-report.pseudo":ROOT/"authored-v3/composed-report.pseudo",
      "native/BUILD.json":ROOT/"native-v3/BUILD.json",
      "native/source-map-report.image.bin":ROOT/"native-v3/source-map-report.image.bin",
      "ATTEMPTS.json":ROOT/"ATTEMPTS.json","JOBS.json":ROOT/"JOBS.json",
      "evidence/SETUP.json":ROOT/"SETUP.json",
      "evidence/seal_report.py":Path(__file__).resolve(),
      "evidence/prepare_base_fixtures.py":Path("/home/qq/hia-source-map-cf09-pipeline/prepare_pipeline_fixtures.py"),
      "evidence/prepare_extended_fixtures.py":ROOT/"prepare_extended_fixtures.py",
      "evidence/extended_report_vectors.py":ROOT/"extended_report_vectors.py",
      "reference/rea_source_map_parser.rs":Path("/home/qq/hia-source-map-cf09-oracle/original/src/mcp/rea_source_map_parser.rs"),
      "reference/rea_source_map.rs":Path("/home/qq/hia-source-map-cf09-oracle/original/src/mcp/rea_source_map.rs"),
      "reference/ORACLE_FROZEN.json":Path("/home/qq/hia-source-map-cf09-oracle/frozen-v1/FROZEN.json")
    }
    required={
      "source_map_report_v1.hepta":SOURCE,"native/source-map-report.image.bin":IMAGE,
      "application_probe.py":PROBE,
      "HEPTA_INPUTS.json":dict(bytes=15174,sha256="5ec6682b6b389aad04270fd78b364470867c2b6159bcdad33754bad4d0db8160"),
      "evidence/prepare_base_fixtures.py":dict(bytes=13205,sha256="c06613525fa2fe018e7cd22189562f08dc6b760a537a7c88b4a712bbca43ad1e"),
      "reference/rea_source_map_parser.rs":dict(bytes=17915,sha256="201ac0637581eddad3a34af444279ce73febf5dad1d29cad28ae92d556cc8cef"),
      "reference/rea_source_map.rs":dict(bytes=7179,sha256="5818f53fca5b4a8a85c844dea7377c26198a66b6e1809f26e88e8cc078f102e0")
    }
    for name,path in files.items():copy(name,path,required.get(name))
    build=json.loads(read(ROOT/"native-v3/BUILD.json"))
    require(build["status"]=="PASS" and build["source"]==SOURCE and build["image"]==IMAGE
            and build["compiler"]==B3 and build["compiler_development_only"] is True,"build identity")
    require(build["hepta_commit"]=="09b54a915d22d268cb8912600b91783923da9c87","build dependency commit")
    scope(build)
    deps=json.loads(read(ROOT/"HEPTA_INPUTS.json"))
    require(len(deps["files"])==50,"official dependency count")
    for name,row in deps["files"].items():read(ROOT/"Hepta"/name,row["identity"])
    require(all(name in deps["files"] and identity==deps["files"][name]["identity"]
                for name,identity in build["hepta_loaded_inputs"].items()),"build undeclared dependency")
    composition=json.loads(read(ROOT/"authored-v3/COMPOSITION.json"))
    fixtures_entries={};upstream_entries={};report_entries={}
    reports=[];upstreams=[];fixture_links=[]
    group_data=(("base",BASE,ROOT/"qualification-private-v1",154,153,8,146,53),
                ("extended",EXT,ROOT/"qualification-extended-v1",21,16,21,0,122))
    for group,fixture_root,gate_root,native_count,vm_count,original_count,private_count,up_count in group_data:
        gate_raw=read(gate_root/"RESULT.json")
        report=json.loads(gate_raw)
        require(report["status"]=="PASS" and report["source"]==SOURCE and report["image"]==IMAGE
                and report["observer"]==PROBE and report["terminal_inputs_rechecked"] is True,"qualification gate identity")
        scope(report)
        require(tuple(report[k] for k in ("native_calls","native_vm_complete_buffers","original_reference_cases",
              "private_boundary_controls","upstream_native_calls"))==
              (native_count,vm_count,original_count,private_count,up_count),"gate coverage")
        require(len(report["rows"])==native_count,"gate row count")
        for name,identity in report["independent_vm"]["inputs"].items():
            require(name in deps["files"] and identity==deps["files"][name]["identity"],"VM undeclared dependency")
        save("evidence/"+("PRIVATE_RESULT.json" if group=="base" else "EXTENDED_RESULT.json"),gate_raw)
        upstream_raw=read(fixture_root/"RESULT.json",report["fixture_manifest"])
        upstream=json.loads(upstream_raw)
        require(upstream["status"]=="PASS" and upstream["semantic_outputs_all_native"] is True
                and upstream["host_carrier_production_runtime"] is False and upstream["oracle"]==ORACLE
                and upstream["observer"]==UP_PROBE,"upstream provenance")
        scope(upstream)
        require(len(upstream["native_calls"])==up_count and len(upstream["fixtures"])==original_count
                and upstream["original_report_calls"]==original_count,"upstream coverage")
        require(group=="base" or upstream["images"]==upstreams[0]["images"],"upstream image drift")
        fixtures_entries[group+"/RESULT.json"]=fixture_root/"RESULT.json"
        actual={}
        for row in upstream["native_calls"]:
            directory=fixture_root/row["case"]/row["label"]
            require(directory.resolve().is_relative_to(fixture_root.resolve()),"upstream path escape")
            key=(row["case"],row["label"])
            require(key not in actual,"duplicate upstream call")
            output=checked_native(directory,row,upstream["images"][row["component"]],UP_PROBE,False)
            actual[key]=dict(path=directory/"output.bin",extent=row["extent"],pin=row["output"])
            for filename in FILES:upstream_entries[group+"/"+row["case"]+"/"+row["label"]+"/"+filename]=directory/filename
        def actual_bytes(label,call):
            row=actual[(label,call)]
            return read(row["path"],row["pin"])[:row["extent"]]
        for fixture in upstream["fixtures"]:
            label=fixture["label"];directory=fixture_root/label
            packet=read(directory/"report-input.bin",fixture["input"])
            request_raw=read(directory/"original-request.jsonl",fixture["original_request"])
            map_raw=read(directory/"map.json")
            request=json.loads(request_raw)
            require(request["op"]=="report" and request["request"]["text"].encode()==map_raw,"Rust request/map input identity")
            original_raw=read(directory/"original.stdout",fixture.get("original_stdout"))
            require(read(directory/"original.stderr")==b"","original Rust stderr")
            original=json.loads(original_raw)
            code=fixture.get("report_error_code",0)
            if code:
                require(original["ok"] is False and original["error"]==ERRORS[code],"original refusal differs")
                require(not (directory/"original-report.json").exists(),"error has successful report bytes")
            else:
                gold=read(directory/"original-report.json",fixture["original_report"])
                prefix=b'{"ok":true,"report":'
                raw=original_raw.rstrip(b"\r\n")
                require(original["ok"] is True and raw.startswith(prefix) and raw.endswith(b"}")
                        and raw[len(prefix):-1]==gold and json.loads(gold)==original["report"],"original raw report slice identity")
                fixtures_entries[group+"/"+label+"/original-report.json"]=directory/"original-report.json"
            require(packet[:8]==b"HSRP0001" and u(packet,8)==1 and u(packet,16)==len(packet)
                    and u(packet,24)==0 and all(u(packet,x)==0 for x in range(144,256,8)),"report packet header")
            position=request["request"]["generated_position"]
            require((u(packet,32),u(packet,40),u(packet,48))==
                    ((1,position["line"],position["column"]) if position else (0,0,0)),"request position metadata")
            for word,call in ((8,"request"),(10,"admission"),(12,"mappings-sort")):
                at,length=u(packet,word*8),u(packet,(word+1)*8)
                require(packet[at:at+length]==actual_bytes(label,call),("transport byte identity",label,call))
            qa,ql=u(packet,112),u(packet,120)
            if position:require(packet[qa:qa+ql]==actual_bytes(label,"query"),"query transport bytes")
            else:require(qa==ql==0,"unexpected query frame")
            adm=actual_bytes(label,"admission")
            require(u(packet,136)==fixture["source_count"]==u(adm,48),"source count transport")
            table=u(packet,128)
            for i in range(fixture["source_count"]):
                at=table+32*i
                ia,il,ha,hl=(u(packet,at+x) for x in (0,8,16,24))
                if u(adm,192+64*i+16)==NONE:require(ia==il==ha==hl==0,"absent content descriptor")
                else:
                    require(packet[ia:ia+il]==actual_bytes(label,"content-index-%04d"%i)
                            and packet[ha:ha+hl]==actual_bytes(label,"content-identity-%04d"%i),"content actual native bytes")
            require(sum(x["case"]==label for x in upstream["native_calls"])==fixture["component_calls"],"fixture call count")
            for filename in ("map.json","report-input.bin","original-request.jsonl","original.stdout","original.stderr"):
                fixtures_entries[group+"/"+label+"/"+filename]=directory/filename
            fixture_links.append(dict(group=group,label=label,packet=PIN(packet),original_stdout=PIN(original_raw),
                original_report=fixture["original_report"],report_error_code=code,
                actual_native_component_regions_byte_identical=True))
        by_label={f["label"]:f for f in upstream["fixtures"]}
        for index,row in enumerate(report["rows"]):
            directory=gate_root/("%04d"%index)
            output=checked_native(directory,row,IMAGE,PROBE,True)
            require(row["complete_buffers_compared"] is True and row["error_output_unchanged"]==(row["code"]!=0),"gate comparison evidence")
            if row["original_reference"]:
                fixture=by_label[row["label"]]
                require(row["input"]==fixture["input"] and row["code"]==fixture.get("report_error_code",0),"gate input/gold pairing")
                if row["code"]==0:
                    gold=read(fixture_root/row["label"]/"original-report.json",fixture["original_report"])
                    require(u(output,16)==len(gold) and output[32:32+len(gold)]==gold,"complete native/original report bytes")
            for filename in FILES:report_entries[group+"/%04d/"%index+filename]=directory/filename
        require(sum(r["independent_vm"] for r in report["rows"])==vm_count
                and sum(r["original_reference"] for r in report["rows"])==original_count,"row coverage totals")
        reports.append(report);upstreams.append(upstream)
    cal=EXT/"quota-calibration"
    for path in sorted(cal.iterdir()):
        if path.is_file():fixtures_entries["extended/quota-calibration/"+path.name]=path
    require(upstreams[1]["oracle_calibration_calls"]==1,"calibration count")
    tar("evidence/fixtures.tar.gz",fixtures_entries)
    tar("evidence/report-native-cases.tar.gz",report_entries)
    tar("evidence/upstream-native-cases.tar.gz",upstream_entries)
    save("evidence/ARCHIVES.json",document(dict(schema="hepta.runtime.source-map-report.archives.v1",archives=archives)))
    summary=dict(schema="hepta.runtime.source-map-report.seal.v1",status="PASS",
        source=SOURCE,image=IMAGE,compiler=B3,hepta_commit=deps["commit"],official_files=50,
        native_calls=sum(r["native_calls"] for r in reports),
        native_vm_complete_buffers=sum(r["native_vm_complete_buffers"] for r in reports),
        original_reference_cases=sum(r["original_reference_cases"] for r in reports),
        private_boundary_controls=sum(r["private_boundary_controls"] for r in reports),
        upstream_native_calls=sum(len(r["native_calls"]) for r in upstreams),original_quota_calibration_calls=1,
        gates={group:PIN(read(path/"RESULT.json")) for group,path in
               (("private",ROOT/"qualification-private-v1"),("extended",ROOT/"qualification-extended-v1"))},
        transport_provenance=fixture_links,all_actual_packet_regions_rechecked=True,
        original_raw_serialization_slices_rechecked=True,full_native_inputs_outputs_workspaces_retained=True,
        fresh_native_executions_in_sealer=0,fresh_rust_executions_in_sealer=0,production_qualified=False,
        public_route_registered=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    save("evidence/SUMMARY.json",document(summary))
    for path,identity in captured.items():require(PIN(path.read_bytes())==identity,"terminal input drift: "+str(path))
    package={str(p.relative_to(OUT)):PIN(p.read_bytes()) for p in sorted(OUT.rglob("*")) if p.is_file()}
    manifest=dict(schema="hepta.runtime.source-map-report.publication.v1",status="SEALED",
        qualified_source=SOURCE,qualified_image=IMAGE,explicit_development_compiler=B3,
        hepta_commit=deps["commit"],official_files=50,files=package,
        native_calls=175,native_vm_complete_buffers=169,original_reference_cases=29,private_boundary_controls=146,
        upstream_native_calls=175,original_quota_calibration_calls=1,
        fresh_native_executions_in_sealer=0,independent_review_included=False,
        public_route_registered=False,production_qualified=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    save("MANIFEST.json",document(manifest))
    print(json.dumps(dict(status="SEALED",path=str(OUT),files=len(package)+1,
        manifest=PIN((OUT/"MANIFEST.json").read_bytes()),source=SOURCE,image=IMAGE,
        native_calls=175,native_vm_complete_buffers=169,original_reference_cases=29,private_boundary_controls=146)),flush=True)
if __name__=="__main__":main()
