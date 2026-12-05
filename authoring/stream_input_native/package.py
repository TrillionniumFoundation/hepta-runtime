#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Link the freshly admitted private coordinator/input/output images."""
from pathlib import Path
from types import ModuleType
import argparse,hashlib,json,subprocess
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
def identity(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def pinned(path,expected):
    if path.is_symlink() or not path.is_file():raise ValueError("Expected ordinary bound input: "+str(path))
    a=path.stat();raw=path.read_bytes();b=path.stat()
    if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns):
        raise ValueError("Input changed while reading: "+str(path))
    if identity(raw)["sha256"]!=expected:raise ValueError("Input digest differs: "+str(path))
    return raw
def module(name,path):
    raw=path.read_bytes();m=ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__);return m
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("construction","manifests","output"):p.add_argument("--"+name,type=Path,required=True)
    for name in ("coordinator-author-sha256","input-author-sha256","output-author-sha256","manifests-sha256"):p.add_argument("--"+name,required=True)
    a=p.parse_args()
    specs=json.loads(pinned(a.manifests,a.manifests_sha256))
    if set(specs)!={"coordinator","input","output","json","sha","stream","codec"}:raise ValueError("Expected complete seven-image composition")
    authors={}
    for name in ("coordinator","input","output"):
        folder=a.construction/(name+"-authored")
        report=json.loads(pinned(folder/"AUTHOR.json",getattr(a,name+"_author_sha256")))
        for rel,pin in report["source_inputs"].items():
            path=Path(rel)
            if path.is_absolute() or ".." in path.parts:raise ValueError("Expected a relative source binding")
            pinned(ROOT/path,pin["sha256"])
        authors[name]=report
    if authors["coordinator"]["schema"]!="hepta.runtime.stream-combined-coordinator.author.v1":
        raise ValueError("Coordinator source schema differs")
    if authors["input"]["schema"]!="hepta.runtime.stream-input-native.author.v1":
        raise ValueError("Input source schema differs")
    mode=authors["input"]["base64_mode"]
    if mode not in (8,9):raise ValueError("Expected deployment-bound input base64 mode")
    expected={name:authors[name]["source"]["sha256"] for name in ("coordinator","input","output")}
    expected.update(json=authors["coordinator"]["source_inputs"]["native/serde_json_span.hepta"]["sha256"],
        sha=authors["coordinator"]["hash_sources"]["sha256"]["sha256"],
        stream=authors["coordinator"]["hash_sources"]["sha256_stream"]["sha256"],
        codec=authors["input"]["source_inputs"]["native/binary_codec.hepta"]["sha256"])
    images={};records={}
    for name,spec in specs.items():
        path=Path(spec["path"]).absolute()
        raw=pinned(path,spec["sha256"]);report=json.loads(raw)
        if (report["schema"],report["abi"],report["target"],report["standalone"],report["buffer_profile"],report.get("qualification"))!=(
            "hepta.runtime.native-module.v1","hepta.runtime.borrowed-bytes.linux-x86_64.v1","linux-x86_64",None,"history.v1","original_native_cold_admission"):
            raise ValueError("Image was not admitted by the complete original cold gate: "+name)
        if report["source_sha256"]!=expected[name]:raise ValueError("HIA component source differs: "+name)
        for key in ("source","image"):
            if Path(report[key]).name!=report[key]:raise ValueError("Expected image/source basename")
        pinned(path.parent/report["source"],expected[name])
        images[name]=pinned(path.parent/report["image"],report["image_sha256"])
        records[name]={"manifest":spec,"manifest_identity":identity(raw),"image":identity(images[name]),
            "source_sha256":expected[name],"compiler_commit":report["compiler_commit"],"compiler_sha256":report["compiler_sha256"]}
    compilers={(r["compiler_commit"],r["compiler_sha256"]) for r in records.values()}
    if len(compilers)!=1:raise ValueError("All private component images must use the same admitted compiler")
    for name in ("coordinator","input","output"):
        filename={"coordinator":"stream_combined_coordinator.hepta","input":"stream_input_native.hepta","output":"stream_output_native.hepta"}[name]
        pinned(a.construction/(name+"-authored")/filename,expected[name])
    layout=module("input_package_layout",ROOT/"authoring/stream_input_native/layout.py").constants()
    out_layout=module("output_package_layout",ROOT/"authoring/stream_output_native/layout.py").constants()
    for name,value in out_layout.items():
        if name in layout and layout[name]!=value:raise ValueError("Shared component layout differs: "+name)
        layout[name]=value
    layout["INPUT_BASE64_MODE"]=mode
    kernel=(ROOT/"authoring/stream_handoff_native/kernel.S").read_bytes()
    kernel_pin=authors["coordinator"]["source_inputs"]["authoring/stream_handoff_native/kernel.S"]["sha256"]
    if identity(kernel)["sha256"]!=kernel_pin:raise ValueError("Combined mechanical carrier differs")
    output=a.output.absolute();output.mkdir(mode=0o700)
    (output/"kernel.S").write_bytes(kernel)
    (output/"layout.inc").write_text("\n".join(f".equ {k},{v}" for k,v in layout.items())+"\n")
    for name,raw in images.items():(output/("owner.bin" if name=="coordinator" else name+".bin")).write_bytes(raw)
    target=output/"hia-stream-combined-private"
    receipts=[]
    for command in (["as","--64","-o","boundary.o","kernel.S"],["ld","-nostdlib","-z","noexecstack","--build-id=none","-o",target.name,"boundary.o"],["readelf","-lW",target.name]):
        with (output/(command[0]+".stdout")).open("xb") as stdout,(output/(command[0]+".stderr")).open("xb") as stderr:
            result=subprocess.run(command,cwd=output,stdout=stdout,stderr=stderr,timeout=30)
        receipts.append({"argv":command,"exit":result.returncode})
        (output/"BUILD-PROCESSES.json").write_text(json.dumps(receipts,sort_keys=True,indent=2)+"\n")
        if result.returncode:raise ValueError("Private ELF link failed")
    segments=(output/"readelf.stdout").read_bytes()
    if b"INTERP" in segments or b"RWE" in segments:raise ValueError("Unexpected executable segment permission or interpreter")
    target.chmod(0o500)
    report={"schema":"hepta.runtime.stream-combined-private.executable.v1","elf":identity(target.read_bytes()),
        "kernel":identity(kernel),"images":records,"base64_mode":mode,"public_activation":False,
        "native_integration_qualified":False,"whole_runtime_replaced":False,"source_root":str(ROOT)}
    (output/"PACKAGE.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
