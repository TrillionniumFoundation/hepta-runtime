#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build and replay the indexed report module against retained original/native fixtures."""
import argparse,hashlib,json,subprocess,sys,tarfile
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B without optimization")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","compiler","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();here=Path(__file__).resolve().parent
    manifest=json.loads((here/"MANIFEST.json").read_bytes())
    require(manifest["schema"]=="hepta.runtime.source-map-report-indexed.publication.v1" and manifest["status"]=="SEALED","publication scope differs")
    for name,expected in manifest["files"].items():
        path=(here/name).resolve(strict=True)
        require(path.is_relative_to(here) and PIN(path.read_bytes())==expected,"package bytes differ: "+name)
    a.hepta=a.hepta.resolve(strict=True);a.compiler=a.compiler.resolve(strict=True)
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    record=manifest["archives"]["fixtures"]
    combined=a.output/"fixtures.tar.gz"
    with combined.open("xb") as out:
        for name in record["parts"]:out.write((here/name).read_bytes())
    require(PIN(combined.read_bytes())==record["compressed"],"recombined fixture archive differs")
    fixtures=a.output/"fixtures";fixtures.mkdir()
    total=0;seen=set()
    with tarfile.open(combined,"r:gz") as archive:
        for entry in archive:
            require(entry.isfile() and entry.size>=0 and entry.name not in seen,"non-regular or repeated archive member")
            seen.add(entry.name);total+=entry.size
            require(total<=record["uncompressed_bytes"] and len(seen)<=record["members"],"archive expansion differs")
            path=(fixtures/entry.name).resolve()
            require(path.is_relative_to(fixtures) and path!=fixtures,"archive path escapes output")
            raw=archive.extractfile(entry).read();require(len(raw)==entry.size,"short archive member")
            path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    require(total==record["uncompressed_bytes"] and len(seen)==record["members"],"archive manifest differs")
    source=a.output/"authored/source_map_report_indexed_v1.hepta"
    commands=[
        [sys.executable,"-I","-B",str(here/"author_report.py"),"--hepta",str(a.hepta),"--output",str(a.output/"authored")],
        [sys.executable,"-I","-B",str(here/"build_report.py"),"--hepta",str(a.hepta),"--compiler",str(a.compiler),
         "--source",str(source),"--output",str(a.output/"native")],
        [sys.executable,"-I","-B",str(here/"qualify_report.py"),"--hepta",str(a.hepta),"--source",str(source),
         "--build",str(a.output/"native/BUILD.json"),"--fixtures",str(fixtures),
         "--output",str(a.output/"qualification"),"--private-controls"]]
    for i,cmd in enumerate(commands):
        child=subprocess.run(cmd,capture_output=True,timeout=1800 if i==2 else 180)
        (a.output/("step-%d.stdout"%i)).write_bytes(child.stdout);(a.output/("step-%d.stderr"%i)).write_bytes(child.stderr)
        require(child.returncode==0,("reproduction step",i,child.stderr.decode(errors="replace")))
        if i==1:
            require(PIN(source.read_bytes())==manifest["source"],"rebuilt source differs")
            require(PIN((a.output/"native/source-map-report-indexed.image.bin").read_bytes())==manifest["image"],"rebuilt native image differs")
    report=json.loads((a.output/"qualification/RESULT.json").read_bytes())
    keys=("native_calls","native_vm_complete_buffers","original_reference_cases","private_boundary_controls")
    require(report["status"]=="PASS" and tuple(report[k] for k in keys)==(214,206,40,174),"replayed gate coverage differs")
    result={"schema":"hepta.runtime.source-map-report-indexed.reproduction.v1","status":"PASS",
        "source":manifest["source"],"image":manifest["image"],**{k:report[k] for k in keys},
        "original_rust_reexecuted":False,"fresh_upstream_components_executed":False,
        "retained_original_report_bytes":True,"retained_native_component_packet_bytes":True,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (a.output/"REPRODUCTION.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()
