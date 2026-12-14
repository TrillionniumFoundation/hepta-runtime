#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay both published report packages with 10M steps and the official ledger."""
import argparse,hashlib,io,json,subprocess,sys,tarfile
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    here=Path(__file__).resolve().parent
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--regular-package",type=Path,default=here.parents[1]/"report")
    p.add_argument("--indexed-package",type=Path,default=here.parents[1]/"report_indexed")
    for n in ("hepta","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in ("regular_package","indexed_package","hepta"):setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    def extract(raw,dest,count,total):
        dest.mkdir();seen=set();size=0
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as archive:
            for item in archive:
                need(item.isfile() and item.size>=0 and item.name not in seen,"archive member")
                path=(dest/item.name).resolve();need(path.is_relative_to(dest) and path!=dest,"archive escape")
                seen.add(item.name);size+=item.size;need(len(seen)<=count and size<=total,"archive bound")
                data=archive.extractfile(item).read();need(len(data)==item.size,"short archive")
                path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
        need(len(seen)==count and size==total,"archive extent")
    r=a.regular_package;i=a.indexed_package
    regular_archive=(r/"evidence/report-native-cases.tar.gz").read_bytes()
    need(PIN(regular_archive)=={"bytes":224536,"sha256":"f7cf230aff4e2ed1163c7a9b116c6db0beb44bd716ecbd8ed71e2691e8eb6e80"},"regular archive identity")
    rc=a.output/"regular-cases";extract(regular_archive,rc,1050,76937723)
    indexed_archive=b"".join((i/("evidence/native-cases.tar.gz.part-%03d"%n)).read_bytes() for n in range(3))
    need(PIN(indexed_archive)=={"bytes":2186097,"sha256":"a160933869df99c4b6e14f3cbd5fa24c0146285e0e4bb09ec54703c786ac7635"},"indexed archive identity")
    ic=a.output/"indexed-cases";extract(indexed_archive,ic,1285,119111717)
    def make(name,source,groups,image,sha,candidates,matched,budget):
        raw=source.read_bytes();need(PIN(raw)["sha256"]==sha,"source pin")
        result={"source":PIN(raw),"image":image,"expected_candidates":candidates,"gates":[],"rows":[]}
        for prefix,path,directory,pin in groups:
            gb=path.read_bytes();need(PIN(gb)["sha256"]==pin,"original gate pin")
            gate=json.loads(gb);need(gate["status"]=="PASS" and gate["source"]==PIN(raw) and gate["image"]==image,"gate identity")
            result["gates"].append({"path":str(path),"identity":PIN(gb)})
            for n,row in enumerate(gate["rows"]):result["rows"].append({"id":prefix+("%04d"%n),"directory":str(directory/("%04d"%n)),"record":row})
        path=a.output/(name+"-catalog.json");path.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        dest=a.output/name
        child=subprocess.run([sys.executable,"-I","-B",str(here/"strict_vm_replay.py"),"--hepta",str(a.hepta),"--source",str(source),
            "--catalog",str(path),"--ledger-manifest",str(here/"HEPTA_LEDGER_INPUTS.json"),"--output",str(dest)],capture_output=True,timeout=2400)
        (a.output/(name+".stdout")).write_bytes(child.stdout);(a.output/(name+".stderr")).write_bytes(child.stderr)
        need(child.returncode==0,(name,child.stderr.decode(errors="replace")))
        report=json.loads((dest/"RESULT.json").read_bytes())
        need(report["candidate_cases"]==candidates and report["complete_native_vm_buffers"]==matched
            and [x["label"] for x in report["budget_exclusions"]]==budget,"strict replay coverage")
        return {"name":name,"source":PIN(raw),"image":image,"result":PIN((dest/"RESULT.json").read_bytes()),
            "candidates":candidates,"complete_buffers":matched,"budget_exclusions":budget}
    regular_image={"bytes":215076,"sha256":"521458240b4d08de4dd5c9a5fab8dc437b550e04b021bc22d073aed426ad84e7"}
    indexed_image={"bytes":247192,"sha256":"58b49d8dc75bcfcd7dafe995f3f9f518d0c5749c72c6e94fac677ef5c757c8e0"}
    need(PIN((r/"native/source-map-report.image.bin").read_bytes())==regular_image,"regular image")
    need(PIN((i/"native/source-map-report-indexed.image.bin").read_bytes())==indexed_image,"indexed image")
    rows=[make("regular",r/"source_map_report_v1.hepta",[
        ("base-",r/"evidence/PRIVATE_RESULT.json",rc/"base","c9ad04865c7fd000cd6a436f0c7f35086d2b603487b3c73d4a8f142d8a8e2e8d"),
        ("extended-",r/"evidence/EXTENDED_RESULT.json",rc/"extended","cda55c17c3bdd2c574b0ee0110cc688d8903d83ee29e7722cea0d15eee90e821")],
        regular_image,"1e1f0221d2f7ddee2787604f4d82a52e83a99d283ece1a0399cd2e1fb3c2ae9f",169,169,[]),
        make("indexed",i/"source_map_report_indexed_v1.hepta",[
        ("",i/"evidence/qualification.json",ic,"5a26b203ee8ba60d572ce9c5f2c21baa8d865fc62007b0c4e077f0d0baefaa17")],
        indexed_image,"4324d339d22f0958149bf94f24cd6edbc37f5c1abd06a5773cb2683157f64d78",206,205,["query-256"])]
    result={"schema":"hepta.runtime.report-strict-vm-portable-replay.v1","status":"PASS","components":rows,
        "steps":10000000,"heap_bytes":134217728,"max_call_depth":128,"original_resource_ledger":True,
        "new_native_calls":0,"new_original_rust_calls":0,"native_source_image_changed":False,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (a.output/"REPLAY.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()
