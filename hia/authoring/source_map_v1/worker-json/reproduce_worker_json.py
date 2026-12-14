#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebuild and qualify raw WorkerRequest HIA framing from pinned public inputs."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
INPUTS={"bytes":3523,"sha256":"e141f34fa2245786bbd756bc56d46bc38b31c4b8adf7e9c09006c3137b65a1f5"}
COMPILER={"bytes":646696,"sha256":"6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"}
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","compiler","oracle-base","runtime","cargo","output"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--cargo-home",type=Path);a=p.parse_args()
    here=Path(__file__).resolve().parent;captured={};phases=[]
    for n in ("hepta","compiler","oracle_base","runtime","cargo"):
        setattr(a,n,getattr(a,n).absolute());need(getattr(a,n).exists(),"missing "+n)
    a.output=a.output.absolute();a.output.mkdir(parents=True,exist_ok=False)
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes();pin=PIN(raw)
        need(path not in captured or captured[path]==pin,"input changed")
        captured[path]=pin;return raw
    script=read(Path(__file__));raw=read(here/"REPRODUCTION_INPUTS.json")
    need(PIN(raw)==INPUTS,"fixed public recipe inputs");inputs=json.loads(raw)
    for n,pin in inputs["files"].items():
        path=(here/n).resolve(strict=True)
        need(path.is_relative_to(here) and PIN(read(path))==pin,"fixed recipe "+n)
    need(PIN(read(a.compiler))==COMPILER,"explicit development compiler")
    def run(name,cmd,timeout):
        child=subprocess.run(cmd,capture_output=True,timeout=timeout)
        (a.output/(name+".stdout")).write_bytes(child.stdout);(a.output/(name+".stderr")).write_bytes(child.stderr)
        phases.append(dict(name=name,command=cmd,returncode=child.returncode,stdout=PIN(child.stdout),stderr=PIN(child.stderr)))
        (a.output/"PHASES.json").write_text(json.dumps(phases,sort_keys=True,indent=2)+"\n")
        need(child.returncode==0,"phase failed; inspect retained streams: "+name)
        print(json.dumps(dict(phase=name,status="PASS")),flush=True)
    py=[sys.executable,"-I","-B"];auth=a.output/"authored";native=a.output/"native";oracle=a.output/"oracle"
    run("author",py+[str(here/"author_worker_json.py"),"--hepta",str(a.hepta),"--output",str(auth)],180)
    source=auth/"source_map_worker_json_v1.hepta"
    need(PIN(read(source))==inputs["source"] and read(source)==read(here/"source/source_map_worker_json_v1.hepta"),"fresh exact source")
    run("native-build",py+[str(here/"build_worker_json.py"),"--hepta",str(a.hepta),"--compiler",str(a.compiler),
        "--source",str(source),"--output",str(native)],180)
    b=json.loads(read(native/"BUILD.json"))
    need(b["source"]==inputs["source"] and b["image"]==inputs["image"]
        and read(Path(b["image_path"]))==read(here/"native/source-map-worker-json.image.bin"),"fresh exact image")
    cmd=py+[str(here/"build_worker_oracle.py"),"--base",str(a.oracle_base),"--runtime",str(a.runtime),
        "--cargo",str(a.cargo),"--output",str(oracle)]
    if a.cargo_home:cmd.append(str(a.cargo_home.absolute()))
    run("original-rust-build-and-tests",cmd,1200)
    common=["--hepta",str(a.hepta),"--source",str(source),"--build",str(native/"BUILD.json")]
    run("raw-worker-json",py+[str(here/"qualify_worker_json.py")]+common+["--oracle",str(oracle),"--output",str(a.output/"qualification")],900)
    run("private-capacities",py+[str(here/"qualify_private.py")]+common+["--gate",str(a.output/"qualification"),"--output",str(a.output/"private")],300)
    run("position-duplicates",py+[str(here/"qualify_position_duplicates.py")]+common+["--oracle",str(oracle),"--output",str(a.output/"position-duplicates")],300)
    results={}
    for n,expected in (("qualification",(311,305,305,311)),("private",(72,72,72,0)),("position-duplicates",(12,12,12,12))):
        raw=read(a.output/n/"RESULT.json");r=json.loads(raw)
        counts=(r["native_calls"],r["complete_native_vm"],r["original_vm_ledger_checks"],r.get("original_rust_calls",r.get("new_original_rust_calls")))
        need(r["status"]=="PASS" and counts==expected,n+": exact observations")
        need(r["source"]==inputs["source"] and r["image"]==inputs["image"],n+": fixed implementation")
        need(not r.get("budget_exclusions",[]),"no budget stops")
        need(all(r[k] is False for k in ("public_route_registered","production_qualified","whole_runtime_replaced","old_stack_removal_qualified")),"scope")
        results[n]=dict(result=PIN(raw),native_calls=counts[0],complete_native_vm=counts[1],original_vm_ledger_checks=counts[2],original_rust_calls=counts[3])
    oracle_pin=PIN(read(oracle/"RESULT.json"))
    for path,pin in captured.items():need(PIN(path.read_bytes())==pin,"terminal input changed")
    result=dict(schema="hepta.runtime.worker-json.public-reproduction.v1",status="PASS",recipe=PIN(script),inputs=INPUTS,
        source=inputs["source"],image=inputs["image"],compiler=COMPILER,explicit_development_compiler=True,
        fresh_compiler_cold_replay=False,native_calls=395,complete_native_vm=389,original_vm_ledger_checks=389,
        original_rust_calls=323,native_only=6,vm_budget_exceeded=0,original_tests_passed=23,original_locked_dependencies=110,
        oracle_build_result=oracle_pin,phases=phases,results=results,replay_separate_from_original_qualification_counts=True,
        terminal_inputs_rechecked=True,full_serde_diagnostic_prose=False,serde_diagnostic_positions_qualified=False,
        typed_request_framing_only=True,source_map_semantics_owned_by_request_component=True,
        public_route_registered=False,production_qualified=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","complete_native_vm","original_vm_ledger_checks","original_rust_calls")}),flush=True)
if __name__=="__main__":main()
