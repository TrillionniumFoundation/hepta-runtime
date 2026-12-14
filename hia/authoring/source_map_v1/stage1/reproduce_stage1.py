#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebuild and rerun the owned regular pipeline using only explicit pinned inputs."""
import argparse,hashlib,json,shutil,subprocess,sys,tarfile
from pathlib import Path,PurePosixPath
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","compiler","report-package","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();package=Path(__file__).resolve().parent
    for n in ("hepta","compiler","report_package"):setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve()
    require(not a.output.exists() and not a.output.is_relative_to(package) and not a.output.is_relative_to(a.report_package),"fresh external output required")
    captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,"input drift")
        captured[path]=raw;return raw
    manifest_raw=read(package/"MANIFEST.json");manifest=json.loads(manifest_raw)
    require(manifest["schema"]=="hepta.runtime.source-map-stage1.publication.v1" and manifest["status"]=="PASS","published manifest")
    for name,pin in manifest["files"].items():
        rel=PurePosixPath(name);require(not rel.is_absolute() and ".." not in rel.parts,"package path")
        path=(package/name).resolve(strict=True)
        require(path.is_relative_to(package) and PIN(read(path))==pin,"package file: "+name)
    report_raw=read(a.report_package/"MANIFEST.json")
    require(PIN(report_raw)==dict(bytes=7285,sha256="acb37fbf209ff27d06c3766d775d9bc3d5ddc56860ddbdc51220028841c0dfed"),"frozen regular report package")
    report=json.loads(report_raw)
    for name,pin in report["files"].items():
        path=(a.report_package/name).resolve(strict=True)
        require(path.is_relative_to(a.report_package) and PIN(read(path))==pin,"report dependency: "+name)
    compiler=read(a.compiler)
    require(PIN(compiler)==dict(bytes=646696,sha256="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"),"explicit development B3")
    linker=Path(shutil.which("ld")).resolve(strict=True)
    require(PIN(read(linker))["sha256"]=="54faa28157794020d1eca7766cfc2264953cb7015d99859434c9366e8c1df543","recorded native linker identity")
    a.output.mkdir(parents=True)
    def extract(archive,destination,select=None,max_members=1200,max_expanded=200000000):
        raw=read(archive);destination.mkdir(parents=True,exist_ok=False);count=0;total=0;written=[]
        with tarfile.open(archive,"r:gz") as tf:
            for item in tf:
                count+=1;total+=item.size
                rel=PurePosixPath(item.name)
                require(item.isfile() and not rel.is_absolute() and ".." not in rel.parts
                        and str(rel)==item.name and "\\" not in item.name
                        and count<=max_members and 0<=item.size<=33554432 and total<=max_expanded,
                        "bounded regular archive entry")
                if select is not None and not select(item.name):continue
                target=destination/item.name;target.parent.mkdir(parents=True,exist_ok=True)
                data=tf.extractfile(item).read(item.size+1);require(len(data)==item.size,"archive length")
                with target.open("xb") as out:out.write(data)
                written.append(item.name)
        return dict(archive=PIN(raw),members=count,expanded=total,retained_members=len(written))
    ref=a.output/"reference";ref.mkdir()
    extracted={}
    for name in ("fixtures.tar.gz","upstream-native-cases.tar.gz"):
        path=a.report_package/"evidence"/name
        (ref/name).write_bytes(read(path))
        selected=None if name=="fixtures.tar.gz" else lambda n:n.endswith("/request/input.bin")
        extracted[name]=extract(path,ref/("fixtures" if name=="fixtures.tar.gz" else "upstream"),selected)
    negative=a.output/"refusal-reference"
    extracted["refusal-fixtures.tar.gz"]=extract(package/"evidence/refusal-fixtures.tar.gz",negative,max_members=400,max_expanded=64000000)
    runs=[]
    def run(label,script,args):
        command=[sys.executable,"-I","-B",str(package/script),*map(str,args)]
        result=subprocess.run(command,capture_output=True,timeout=600)
        (a.output/(label+".stdout")).write_bytes(result.stdout);(a.output/(label+".stderr")).write_bytes(result.stderr)
        record=dict(label=label,command=command,returncode=result.returncode,stdout=PIN(result.stdout),stderr=PIN(result.stderr))
        runs.append(record)
        require(result.returncode==0,("reproduction stage",label,result.stderr.decode(errors="replace")))
        print(json.dumps({"stage":label,"status":"PASS"}),flush=True)

    run("author","author_stage1.py",["--hepta",a.hepta,"--components",package/"COMPONENTS.v4.json","--output",a.output/"authored"])
    fresh_source=a.output/"authored/source_map_stage1_v1.hepta"
    require(fresh_source.read_bytes()==read(package/"source_map_stage1_v1.hepta"),"source reproduction")
    run("build","build_stage1.py",["--hepta",a.hepta,"--compiler",a.compiler,"--source",fresh_source,"--output",a.output/"native"])
    fresh_build=json.loads((a.output/"native/BUILD.json").read_bytes())
    require(fresh_build["source"]==manifest["source"] and fresh_build["image"]==manifest["image"]
            and fresh_build["object"]==manifest["object"],"exact source/object/image reproduction")
    run("pipeline","qualify_pipeline_v4.py",["--hepta",a.hepta,"--source",fresh_source,
        "--build",a.output/"native/BUILD.json","--reference",ref,"--observer",package/"owned_application_probe.py",
        "--report-image",a.report_package/"native/source-map-report.image.bin",
        "--report-probe",a.report_package/"application_probe.py","--output",a.output/"pipeline"])
    run("refusals","qualify_refusals_v3.py",["--hepta",a.hepta,"--source",fresh_source,
        "--build",a.output/"native/BUILD.json","--reference",negative,"--pipeline-reference",ref,
        "--observer",package/"owned_application_probe.py","--output",a.output/"refusals"])
    pipeline=json.loads((a.output/"pipeline/RESULT.json").read_bytes())
    refusal=json.loads((a.output/"refusals/RESULT.json").read_bytes())
    require(pipeline["status"]==refusal["status"]=="PASS" and pipeline["native_calls"]==58
            and pipeline["complete_stage1_vm"]==22 and pipeline["full_vm_budget_exceeded"]==1
            and refusal["native_calls"]==63 and refusal["complete_native_vm"]==61
            and refusal["vm_allocation_failure_cases"]==20,"complete qualified gates")
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal retained input drift")
    result=dict(schema="hepta.runtime.source-map-stage1.public-reproduction.v1",status="PASS",
        initial_publication_manifest=PIN(manifest_raw),report_manifest=PIN(report_raw),
        compiler=PIN(compiler),linker=PIN(read(linker)),source=fresh_build["source"],
        image=fresh_build["image"],object=fresh_build["object"],extracted=extracted,commands=runs,
        native_calls=121,complete_native_vm=83,additional_complete_resource_vm=21,
        full_vm_budget_exceeded=1,original_vm_ledger_checks=105,
        original_rust_calls=0,upstream_component_calls=0,retained_original_rust_references=78,
        original_budgets_overridden=False,production_qualified=False,public_route_registered=False,
        whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"REPRODUCTION.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","complete_native_vm","additional_complete_resource_vm","full_vm_budget_exceeded")}),flush=True)
if __name__=="__main__":main()
