#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the HIA report encoder against retained original/native fixture bytes."""
import argparse, hashlib, json, subprocess, sys, tarfile
from pathlib import Path

PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def require(ok,message):
    if not ok: raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","compiler","output"): p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    here=Path(__file__).resolve().parent
    manifest=json.loads((here/"MANIFEST.json").read_bytes())
    require(manifest["schema"]=="hepta.runtime.source-map-report.publication.v1"
            and manifest["status"]=="SEALED","publication manifest differs")
    for name,expected in manifest["files"].items():
        path=(here/name).resolve(strict=True)
        require(path.is_relative_to(here) and PIN(path.read_bytes())==expected,"package input differs: "+name)
    a.hepta=a.hepta.resolve(strict=True);a.compiler=a.compiler.resolve(strict=True)
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    fixtures=a.output/"fixtures";fixtures.mkdir()
    total=0;seen=set()
    with tarfile.open(here/"evidence/fixtures.tar.gz","r:gz") as archive:
        for entry in archive:
            require(entry.isfile() and entry.size>=0 and entry.name not in seen,"non-regular or repeated fixture member")
            seen.add(entry.name);total+=entry.size
            require(total<=256<<20 and len(seen)<=512,"fixture archive expansion bound")
            path=(fixtures/entry.name).resolve()
            require(path.is_relative_to(fixtures) and path!=fixtures,"fixture path leaves output")
            raw=archive.extractfile(entry).read()
            require(len(raw)==entry.size,"short fixture member")
            path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    commands=[
        [sys.executable,"-I","-B",str(here/"author_report.py"),"--hepta",str(a.hepta),"--output",str(a.output/"authored")],
        [sys.executable,"-I","-B",str(here/"build_report.py"),"--hepta",str(a.hepta),"--compiler",str(a.compiler),
         "--source",str(a.output/"authored/source_map_report_v1.hepta"),"--output",str(a.output/"native")]
    ]
    observations=[]
    for index,command in enumerate(commands):
        child=subprocess.run(command,capture_output=True,timeout=180)
        (a.output/("step-%d.stdout"%index)).write_bytes(child.stdout)
        (a.output/("step-%d.stderr"%index)).write_bytes(child.stderr)
        require(child.returncode==0,("author/build",index,child.stderr.decode(errors="replace")))
        observations.append(dict(step=index,returncode=child.returncode,stdout=PIN(child.stdout),stderr=PIN(child.stderr)))
    source=a.output/"authored/source_map_report_v1.hepta"
    image=a.output/"native/source-map-report.image.bin"
    require(PIN(source.read_bytes())==manifest["qualified_source"],"reproduced source differs")
    require(PIN(image.read_bytes())==manifest["qualified_image"],"reproduced image differs")
    reports=[]
    for group in ("base","extended"):
        command=[sys.executable,"-I","-B",str(here/"qualify_report.py"),"--hepta",str(a.hepta),
            "--source",str(source),"--build",str(a.output/"native/BUILD.json"),
            "--fixtures",str(fixtures/group),"--output",str(a.output/("qualification-"+group))]
        if group=="base": command.append("--private-controls")
        child=subprocess.run(command,capture_output=True,timeout=1800)
        (a.output/(group+".stdout")).write_bytes(child.stdout)
        (a.output/(group+".stderr")).write_bytes(child.stderr)
        require(child.returncode==0,("qualification",group,child.stderr.decode(errors="replace")))
        report=json.loads((a.output/("qualification-"+group)/"RESULT.json").read_bytes())
        require(report["status"]=="PASS","qualification did not pass")
        reports.append(report)
    result=dict(schema="hepta.runtime.source-map-report.reproduction.v1",status="PASS",
        source=PIN(source.read_bytes()),image=PIN(image.read_bytes()),
        native_calls=sum(r["native_calls"] for r in reports),
        native_vm_complete_buffers=sum(r["native_vm_complete_buffers"] for r in reports),
        original_reference_cases=sum(r["original_reference_cases"] for r in reports),
        private_boundary_controls=sum(r["private_boundary_controls"] for r in reports),
        original_rust_reexecuted=False,retained_original_reference_bytes=True,
        fresh_upstream_components_executed=False,retained_native_component_packet_bytes=True,
        public_route_registered=False,production_qualified=False,whole_runtime_replaced=False,
        old_stack_removal_qualified=False)
    require((result["native_calls"],result["native_vm_complete_buffers"],
        result["original_reference_cases"],result["private_boundary_controls"])==(175,169,29,146),
        "reproduction coverage differs")
    (a.output/"REPRODUCTION.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()
