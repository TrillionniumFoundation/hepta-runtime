#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Verify complete indexed evidence and create a compact publication."""
import argparse,gzip,hashlib,json,shutil,sys,tarfile
from pathlib import Path
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def require(ok,message):
    if not ok:raise ValueError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run isolated -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("root","qualification","output","official-inputs","oracle-build-manifest"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();root=a.root.resolve(strict=True);gate=a.qualification.resolve(strict=True)
    report_raw=(gate/"RESULT.json").read_bytes();report=json.loads(report_raw)
    require(report["status"]=="PASS","qualification is not complete")
    require(report["smoke"] is False and report["counts"]["native_calls"]==460
            and report["counts"]["original_requests"]==439 and report["counts"]["vm_complete_buffers"]==398,
            "publication scope differs from completed gate")
    require(len(report["json_diagnostics"])==221 and all(x["diagnostic_family_equal"] and x["source_position_equal"]
            for x in report["json_diagnostics"]),"JSON diagnostic gate incomplete")
    require(set(report["domain_error_codes"])==set(range(64,80))|set(range(129,147)),"semantic error coverage incomplete")
    for name,identity in report["inputs"].items():
        require(pin(Path(name).read_bytes())==identity,"qualification input drift: "+name)
    expected_files=[];observations=report["observations"]
    require(len(observations)==460,"native observations missing")
    for entry in observations:
        directory=gate/entry["case"];require(directory.parent==gate,"case path escapes qualification")
        for name,key in [("input.bin","input"),("output.bin","output"),("workspace.bin","workspace"),("native.stdout","native_receipt")]:
            require(pin((directory/name).read_bytes())==entry[key],"case artifact differs: "+str(directory/name))
        receipt=json.loads((directory/"native.stdout").read_bytes());request=json.loads((directory/"request.json").read_bytes())
        require((directory/"native.stderr").read_bytes()==b"","native stderr differs")
        require(receipt["core_u32"]==entry["core_u32"] and receipt["source_unchanged"] and receipt["readonly_source"]
                and receipt["sealed_read_execute_image"] and receipt["inaccessible_buffer_boundary_pages"],"native guard receipt differs")
        for field,key in [("input_sha256","input"),("output_sha256","output"),("workspace_sha256","workspace")]:
            require(receipt[field]==entry[key]["sha256"],"receipt hash differs")
        require(request["source_sha256"]==entry["input"]["sha256"] and request["image_sha256"]==receipt["artifact_sha256"]
                and request["capacity"]==entry["capacity"] and request["workspace_size"]==entry["workspace_size"],"request differs")
        expected_files.extend(directory/name for name in
            ("input.bin","output.bin","workspace.bin","request.json","native.stdout","native.stderr"))
    trace=gate/"original-rust.jsonl.gz";require(pin(trace.read_bytes())==report["original_trace"],"oracle archive differs")
    records=[]
    with gzip.open(trace,"rb") as handle:
        for line in handle:
            record=json.loads(line);require(record["index"]==len(records),"original trace discontinuous")
            json.loads(record["request"]);json.loads(record["response"]);records.append(record)
    require(len(records)==439,"original trace count differs")
    require(sum(x["vm_complete_buffers_compared"] for x in observations)==398,"VM count differs")
    for entry in observations:
        if "original_request" in entry:require(0<=entry["original_request"]<len(records),"oracle trace link outside corpus")
    a.output.mkdir(parents=True,exist_ok=False)
    def copy(source,name):
        destination=a.output/name;destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,destination)
    root_files=["README.md","indexed.pseudo","author_indexed.py","build_indexed.py","application_probe.py",
                "indexed_vectors.py","regular_vectors.py","qualify_indexed.py","verify_indexed_oracle.py","build_indexed_oracle.py",
                "oracle-indexed-parser.rs.append","oracle-indexed-parent.rs.append","freeze_indexed.py",
                "generated-v2/source_map_indexed_v1.hepta","generated-v2/source_map_indexed_v1_composition.json",
                "native-v2/source-map-indexed.image.bin","native-v2/BUILD.json",
                "native-v2/source-map-indexed.receipt.json","native-v2/source-map-indexed.stdout.log",
                "native-v2/source-map-indexed.stderr.log","native-v2/source-map-indexed.request.json"]
    for name in root_files:copy(root/name,name)
    copy(gate/"RESULT.json","evidence/qualification.json");copy(trace,"evidence/original-rust.jsonl.gz")
    for stream in ("stdout","stderr"):copy(root/(gate.name+"."+stream),"evidence/qualification."+stream)
    copy(root/(gate.name+".command.json"),"evidence/qualification-command.json")
    copy(a.official_inputs,"evidence/official09-inputs.json")
    oracle_root=a.oracle_build_manifest.resolve(strict=True).parent
    copy(a.oracle_build_manifest,"evidence/oracle/BUILD.json")
    for name in ["test-original-source-map.stdout","test-original-source-map.stderr","test-original-source-map.json",
                 "build-original.stdout","build-original.stderr","build-original.json","dependency-lock-subset.json"]:
        copy(oracle_root/"receipts"/name,"evidence/oracle/"+name)
    copy(oracle_root.parent/"recipe/indexed-extension.json","evidence/oracle/indexed-extension.json")
    archive=a.output/"evidence/cases.tar.gz"
    with archive.open("wb") as sink:
        with gzip.GzipFile(filename="",mode="wb",fileobj=sink,mtime=0,compresslevel=6) as gz:
            with tarfile.open(mode="w",fileobj=gz,format=tarfile.PAX_FORMAT) as tar:
                for path in sorted(expected_files):
                    info=tar.gettarinfo(str(path),arcname=str(path.relative_to(gate)))
                    info.uid=info.gid=0;info.uname=info.gname="";info.mtime=0;info.mode=0o644
                    with path.open("rb") as content:tar.addfile(info,content)
    recheck={"schema":"hepta.runtime.source-map-indexed.evidence-recheck.v1","status":"PASS",
             "qualification":pin(report_raw),"native_observations_rechecked":len(observations),
             "complete_native_files_archived":len(expected_files),"original_requests_rechecked":len(records),
             "all_original_responses_retained":True,"vm_complete_buffer_claims_rechecked":398,
             "cases_archive":pin(archive.read_bytes()),"source":report["source"],"image":report["image"],
             "original_source_tests_preserved":23,"old_stack_removal_qualified":False}
    (a.output/"evidence/recheck.json").write_text(json.dumps(recheck,sort_keys=True,indent=2)+"\n")
    files={str(path.relative_to(a.output)):pin(path.read_bytes()) for path in sorted(a.output.rglob("*")) if path.is_file()}
    manifest={"schema":"hepta.runtime.source-map-indexed.publication.v1","files":files,
              "scope":"complete raw JSON regular/indexed admission, native DFS/VLQ flattening and stable sorted mappings",
              "official_hepta_commit":report["official_hepta_commit"],"native_source":report["source"],"native_image":report["image"],
              "qualification":pin(report_raw),"complete_native_observations":460,"full_original_requests":439,
              "serde_full_text_renderer":False,"public_route_registered":False,"production_activated":False,
              "whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    out=a.output/"publication-manifest.json";out.write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"PASS","publication":str(a.output),"manifest":pin(out.read_bytes()),
                      "file_count":len(files)+1,"total_bytes":sum(v["bytes"] for v in files.values())+out.stat().st_size,
                      "archive":pin(archive.read_bytes()),"qualification":pin(report_raw)},sort_keys=True))
if __name__=="__main__":main()
