#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reauthor, compile, and qualify the owned HSIX-to-JSON HIA image."""
import argparse,hashlib,io,json,subprocess,sys,tarfile
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","compiler","report-indexed-package","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();here=Path(__file__).resolve().parent
    for n in ("hepta","compiler","report_indexed_package"):setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    manifest=json.loads((here/"INPUTS.json").read_bytes())
    need(manifest["source"]["sha256"]=="ec5d59a69f122d19bd74c8067d0b707a82502db72d56c3f0fcb3a8f6a2564e34"
        and manifest["image"]["sha256"]=="9588fe8913176b90647878f3cc93f101f677a1fa3dadb431298820939a36097b","fixed stage2 identity")
    for name,pin in manifest["files"].items():
        path=(here/name).resolve(strict=True);need(path.is_relative_to(here) and PIN(path.read_bytes())==pin,"input file differs")
    compressed=b"".join((a.report_indexed_package/("evidence/fixtures.tar.gz.part-%03d"%n)).read_bytes() for n in range(5))
    need(PIN(compressed)=={"bytes":4944291,"sha256":"b07548690a29afa4fcaabd58c79c2db9dfa1f963cadfd5f83bc1b3de6ff40245"},"retained native/original fixture archive")
    fixtures=a.output/"fixtures";fixtures.mkdir();count=total=kept=0;seen=set()
    with tarfile.open(fileobj=io.BytesIO(compressed),mode="r:gz") as archive:
        for item in archive:
            need(item.isfile() and item.size>=0 and item.name not in seen,"archive member")
            count+=1;total+=item.size;seen.add(item.name);need(count<=920 and total<=557835447,"archive expansion")
            path=(fixtures/item.name).resolve();need(path.is_relative_to(fixtures) and path!=fixtures,"archive escape")
            parts=Path(item.name).parts
            if item.name=="RESULT.json" or len(parts)==2 and parts[1] in ("report-input.bin","original.stdout","original-report.json"):
                body=archive.extractfile(item).read();need(len(body)==item.size,"short fixture")
                path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(body);kept+=1
    need(count==920 and total==557835447,"archive inventory")
    source=a.output/"authored/source_map_stage2_indexed_v1.hepta"
    commands=[
        [sys.executable,"-I","-B",str(here/"author_stage2.py"),"--hepta",str(a.hepta),"--components",str(here/"COMPONENTS.json"),"--output",str(a.output/"authored")],
        [sys.executable,"-I","-B",str(here/"build_stage2.py"),"--hepta",str(a.hepta),"--compiler",str(a.compiler),"--source",str(source),"--output",str(a.output/"native")],
        [sys.executable,"-I","-B",str(here/"qualify_stage2.py"),"--hepta",str(a.hepta),"--source",str(source),"--build",str(a.output/"native/BUILD.json"),
            "--fixtures",str(fixtures),"--output",str(a.output/"qualification"),"--private-controls"],
        [sys.executable,"-I","-B",str(here/"qualify_ownership.py"),"--hepta",str(a.hepta),"--source",str(source),"--qualification",str(a.output/"qualification"),
            "--output",str(a.output/"ownership")]]
    for index,cmd in enumerate(commands):
        child=subprocess.run(cmd,capture_output=True,timeout=2400 if index>=2 else 180)
        (a.output/("step-%d.stdout"%index)).write_bytes(child.stdout);(a.output/("step-%d.stderr"%index)).write_bytes(child.stderr)
        need(child.returncode==0,(index,child.stderr.decode(errors="replace")))
        if index==0:need(PIN(source.read_bytes())==manifest["source"],"reauthored source identity")
        if index==1:need(PIN((a.output/"native/source-map-stage2-indexed.so").read_bytes())==manifest["image"],"rebuilt image identity")
    gate=json.loads((a.output/"qualification/RESULT.json").read_bytes());owned=json.loads((a.output/"ownership/RESULT.json").read_bytes())
    need(gate["status"]=="PASS" and (gate["native_calls"],gate["native_vm_complete_buffers"],gate["vm_candidate_cases"],
        gate["original_reference_cases"],gate["private_controls"])==(150,141,142,40,110),"component coverage")
    need([x["label"] for x in gate["vm_budget_exclusions"]]==["query-256"],"explicit bounded VM exclusion")
    need(owned["status"]=="PASS" and owned["vm_baseline_cases"]==2 and owned["vm_allocation_failure_cases"]==43,"allocation cleanup coverage")
    result={"schema":"hepta.runtime.source-map-stage2-indexed.reproduction.v1","status":"PASS","source":manifest["source"],"image":manifest["image"],
        "native_calls":150,"complete_native_vm":141,"vm_candidates":142,"vm_budget_exclusions":["query-256"],
        "retained_original_rust_cases":40,"original_rust_reexecuted":False,"private_controls":110,
        "allocation_vm_baselines":2,"allocation_vm_failures":43,"allocation_native_fault_injection":False,
        "first_owned_stage_executed":False,"new_semantic_coverage_from_replay":False,"retained_fixture_files":kept,
        "qualification":PIN((a.output/"qualification/RESULT.json").read_bytes()),"ownership":PIN((a.output/"ownership/RESULT.json").read_bytes()),
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (a.output/"REPRODUCTION.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()
