#!/usr/bin/env python3
"""Seal the completed pure source-map fixture evidence for review."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

HERE=Path(__file__).resolve().parent
QUAL=HERE/"qualification-rebuilt-v1"
RESULT_SHA="0a19fc15268665a20e8af23d153e501a87a52dd93d36650e75ec50804a73699f"
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def require(condition,message):
    if not condition:
        raise ValueError(message)

def write_json(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")

def archive(path,members):
    with path.open("wb") as dest:
        with gzip.GzipFile(fileobj=dest,filename="",mode="wb",mtime=0) as zipped:
            with tarfile.open(fileobj=zipped,mode="w",format=tarfile.USTAR_FORMAT) as tar:
                for name,raw in members:
                    item=tarfile.TarInfo(name)
                    item.size=len(raw)
                    item.mode=0o644
                    item.uid=item.gid=item.mtime=0
                    item.uname=item.gname=""
                    tar.addfile(item,io.BytesIO(raw))
    return PIN(path.read_bytes())

def main():
    report_raw=(QUAL/"RESULT.json").read_bytes()
    require(PIN(report_raw)["sha256"]==RESULT_SHA,"final result differs")
    report=json.loads(report_raw)
    require(report["status"]=="PASS","full gate not passed")
    counts=report["counts"]
    require(counts["native_calls"]==653 and counts["vm_complete_buffer_comparisons"]==646,
            "complete final call counts differ")
    fixed=[("generated-v1/source_map_mappings_v1.hepta","native_source"),
           ("native-v1/source-map-mappings.image.bin","native_image"),
           ("reference/rea_source_map_parser.rs","original_rust"),
           ("native_probe.py","native_probe"),("qualify_mappings.py","qualifier")]
    for path,key in fixed:
        require(PIN((HERE/path).read_bytes())==report[key],path+": final input differs")
    require(PIN((QUAL/"original-rust.jsonl.gz").read_bytes())==report["original_trace"],
            "original Rust trace differs")
    members=[]
    names=set()
    for row in report["observations"]:
        label=row["case"]
        require(label and "/" not in label and label not in names,"bad or duplicate case")
        names.add(label)
        directory=QUAL/label
        rawfiles={}
        for file,key in (("input.bin","input"),("output.bin","output"),("workspace.bin","workspace")):
            rawfiles[file]=(directory/file).read_bytes()
            require(PIN(rawfiles[file])==row[key],label+": "+key+" differs")
        for file in ("request.json","stdout.log","stderr.log"):
            rawfiles[file]=(directory/file).read_bytes()
        require(rawfiles["stderr.log"]==b"",label+": unexpected child stderr")
        request=json.loads(rawfiles["request.json"])
        receipt=json.loads(rawfiles["stdout.log"])
        require(request["input_sha256"]==row["input"]["sha256"] and
                request["capacity"]==row["output"]["bytes"] and
                request["workspace_size"]==row["workspace"]["bytes"],label+": request differs")
        require(receipt["status"]=="returned" and receipt["abi_status"]==0 and
                receipt["core_u32"]==row["core_u32"] and receipt["source_unchanged"] and
                receipt["forbidden_compiler_modules_loaded"]==[],label+": receipt status differs")
        for key in ("input","output","workspace"):
            require(receipt[key+"_sha256"]==row[key]["sha256"],label+": receipt hash differs")
        require(receipt["runner_sha256"]==report["native_probe"]["sha256"] and
                receipt["image_sha256"]==report["native_image"]["sha256"] and
                receipt["hia_source_sha256"]==report["native_source"]["sha256"],
                label+": receipt owner differs")
        members.extend((label+"/"+file,rawfiles[file]) for file in sorted(rawfiles))
    require(len(names)==counts["native_calls"],"case archive incomplete")
    cases_pin=archive(QUAL/"native-cases.tar.gz",members)
    case_receipt={"schema":"hepta.runtime.source-map-native-case-archive.v1",
                  "cases":len(names),"members":len(members),"result":PIN(report_raw),
                  "archive":cases_pin,"all_input_output_workspace_hashes_verified":True,
                  "all_child_receipts_verified":True,
                  "archive_paths_relative_to_qualification_directory":True}
    write_json(QUAL/"CASE_ARCHIVE.json",case_receipt)
    paths=["README.md","author_mappings.py","mappings.pseudo","build_mappings.py",
           "native_probe.py","qualify_mappings.py","seal_mappings.py","PORTABILITY.json",
           "oracle_build_contract.py","oracle-manifest-contract-check.json","HEPTA_INPUTS.json",
           "reference/rea_source_map_parser.rs",
           "generated-v1/source_map_mappings_v1.hepta",
           "generated-v1/source_map_mappings_v1_composition.json",
           "native-v1/RESULT.json","native-v1/source-map-mappings.image.bin",
           "qualification-rebuilt-v1/RESULT.json",
           "qualification-rebuilt-v1/JOB.json",
           "qualification-rebuilt-v1/original-rust.jsonl.gz",
           "qualification-rebuilt-v1/original.stderr.log",
           "qualification-rebuilt-v1/native-cases.tar.gz",
           "qualification-rebuilt-v1/CASE_ARCHIVE.json"]
    payload={path:(HERE/path).read_bytes() for path in paths}
    manifest={"schema":"hepta.runtime.source-map-review-package.v1","status":"PASS",
              "files":{path:PIN(raw) for path,raw in sorted(payload.items())},
              "dependencies":{"hepta_commit":"09b54a915d22d268cb8912600b91783923da9c87",
                              "authoring":"Hepta source Builder and assembler",
                              "independent_vm":"Hepta hia_program_runtime",
                              "compiler_sha256":"6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3",
                              "original_oracle_sha256":report["oracle"]["sha256"],
                              "old_runtime_authoring_support_required":False},
              "counts":counts,"public_route_registered":False,"public_route_qualified":False,
              "production_activated":False,"whole_runtime_replaced":False,
              "old_stack_removal_qualified":False}
    write_json(HERE/"MANIFEST.json",manifest)
    payload["MANIFEST.json"]=(HERE/"MANIFEST.json").read_bytes()
    package=archive(HERE/"source_map_core_review_cf09_v2.tar.gz",sorted(payload.items()))
    print(json.dumps({"status":"SEALED","files":len(payload),"cases":cases_pin,
                      "package":package,"manifest":PIN(payload["MANIFEST.json"])},sort_keys=True))

if __name__=="__main__":
    main()
