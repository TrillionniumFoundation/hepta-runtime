#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Revalidate the 398 retained indexed native observations using the unchanged official VM."""
import argparse,hashlib,json,sys,tarfile
from pathlib import Path,PurePosixPath
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
MANIFEST=dict(bytes=6644,sha256="194211b6ad9fe6d2d813f8415bfbdcc959bb413e33313dd335dbe0bfd469caf6")
QUALIFICATION=dict(bytes=594641,sha256="c01d062eae0630fcfe14be6a837b5d5b3a24df93053b4c9d866e77afd613b6d8")
SOURCE=dict(bytes=298147,sha256="b3b077e8553ef07ce51e9a130e146120a25d6eff3d66dc7ebc6883df8e6862ee")
ARCHIVE=dict(bytes=3072968,sha256="468617ce24ec153d6210d2217aff20f6a1cee4bd174b776b5537243f286cca70")
LEDGER="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d"
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("indexed-package","hepta","official-inputs","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in ("indexed_package","hepta","official_inputs"):setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False);captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes();pin=PIN(raw)
        need(path not in captured or captured[path]==pin,"input drift");captured[path]=pin;return raw
    script=read(Path(__file__));raw=read(a.indexed_package/"publication-manifest.json");need(PIN(raw)==MANIFEST,"published indexed identity")
    manifest=json.loads(raw)
    for name,pin in manifest["files"].items():
        path=(a.indexed_package/name).resolve(strict=True)
        need(path.is_relative_to(a.indexed_package) and PIN(read(path))==pin,"original published file "+name)
    original_raw=read(a.indexed_package/"evidence/qualification.json");need(PIN(original_raw)==QUALIFICATION,"original qualification")
    original=json.loads(original_raw);need(original["status"]=="PASS" and original["counts"]["native_calls"]==460
        and original["counts"]["vm_complete_buffers"]==398,"original retained observation scope")
    source=read(a.indexed_package/"generated-v2/source_map_indexed_v1.hepta");need(PIN(source)==SOURCE,"original HIA source")
    dependency_raw=read(a.official_inputs);need(PIN(dependency_raw)["sha256"]==LEDGER,"official source manifest")
    deps=json.loads(dependency_raw);need(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87"
        and len(deps["files"])==57,"official dependency closure")
    for name,pin in deps["files"].items():
        path=(a.hepta/name).resolve(strict=True)
        need(path.is_relative_to(a.hepta) and PIN(read(path))==pin["identity"],"official input "+name)
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    program=assemble_program(source);entry=program.as_dict()["functions"][0]
    selected=[(i,r) for i,r in enumerate(original["observations"]) if r["vm_complete_buffers_compared"]]
    need(len(selected)==398 and len({r["case"] for i,r in selected})==398,"exact original VM selection")
    wanted={};pending={};records={};order=[];rows={};member_pins={}
    for index,record in selected:
        label=record["case"];parts=PurePosixPath(label).parts
        need(len(parts)==1 and label not in (".",".."),"case path")
        records[label]=(index,record);pending[label]={};order.append(label)
        for name,key in (("input.bin","input"),("output.bin","output"),("workspace.bin","workspace"),("native.stdout","native_receipt")):
            wanted[label+"/"+name]=(label,name,record[key])
    archive=a.indexed_package/"evidence/cases.tar.gz";need(PIN(read(archive))==ARCHIVE,"fixed original archive")
    seen=set();members=expanded=0;log=(a.output/"observations.jsonl").open("x")
    with tarfile.open(archive,"r|gz") as tf:
        for member in tf:
            members+=1;expanded+=member.size;path=PurePosixPath(member.name)
            need(member.isfile() and not path.is_absolute() and ".." not in path.parts
                and member.name not in seen and members<=10000 and 0<=member.size<=128<<20
                and expanded<=2<<30,"bounded regular archive")
            seen.add(member.name)
            if member.name not in wanted:continue
            label,name,pin=wanted[member.name];raw=tf.extractfile(member).read()
            need(PIN(raw)==pin,"original native archive byte identity");member_pins[member.name]=pin
            pending[label][name]=raw
            if len(pending[label])!=4:continue
            data=pending.pop(label);index,record=records[label]
            incoming=data["input.bin"];out=data["output.bin"];work=data["workspace.bin"]
            receipt=json.loads(data["native.stdout"])
            need(receipt["status"]=="returned" and receipt["abi_status"]==0 and receipt["core_u32"]==record["core_u32"]
                and receipt["input_sha256"]==PIN(incoming)["sha256"] and receipt["output_sha256"]==PIN(out)["sha256"]
                and receipt["workspace_sha256"]==PIN(work)["sha256"]
                and receipt["artifact_sha256"]==original["image"]["sha256"] and receipt["source_unchanged"],"original native receipt")
            need(len(out)==record["capacity"] and len(work)==record["workspace_size"],"full reference capacities")
            owners=[_Owner(-1,bytearray(incoming)),_Owner(-2,bytearray(b"\xa5"*len(out))),_Owner(-3,bytearray(b"\x5a"*len(work)))]
            machine=_Machine(program,10000000,128<<20,None,128);complete=False;budget=False;value=None
            directory=a.output/label;directory.mkdir()
            try:values=machine.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])
            except HIAProgramBudgetExceeded as error:
                need(error.code=="steps","only explicitly recorded official step refusal")
                budget=True;ledger=machine.report("f0","budget_exceeded",error=error,external_roots=tuple(owners))
                (directory/"budget-output.bin").write_bytes(owners[1].data)
                (directory/"budget-workspace.bin").write_bytes(owners[2].data)
            else:
                need(values==[record["core_u32"]] and bytes(owners[0].data)==incoming
                    and bytes(owners[1].data)==out and bytes(owners[2].data)==work,"complete original native/official VM byte equality")
                need(not machine.owners and not machine.chains and machine.loans_started==machine.loans_ended,"original VM resource cleanup")
                complete=True;value=values[0];ledger=machine.report("f0","returned",values=values,external_roots=tuple(owners))
            need(bytes(owners[0].data)==incoming,"original input unchanged")
            ledger_raw=(json.dumps(ledger,sort_keys=True,indent=2)+"\n").encode();(directory/"VM.json").write_bytes(ledger_raw)
            row=dict(label=label,original_observation_index=index,run_sequence=len(rows),input=PIN(incoming),
                retained_native_output=PIN(out),retained_native_workspace=PIN(work),retained_native_receipt=PIN(data["native.stdout"]),
                original_result=record["core_u32"],vm_result=value,vm_output=PIN(owners[1].data),vm_workspace=PIN(owners[2].data),
                complete_native_vm=complete,budget_exceeded=budget,original_vm_ledger_checked=True,
                vm_ledger=PIN(ledger_raw),vm=ledger,original_semantic_reference=record.get("original_request"),
                new_native_execution=False,new_rust_execution=False)
            rows[label]=row;log.write(json.dumps(row,sort_keys=True)+"\n");log.flush()
            if len(rows)%25==0:print(json.dumps({"completed_observations":len(rows),"last":label,
                "complete_vm":sum(r["complete_native_vm"] for r in rows.values()),"budget_stops":sum(r["budget_exceeded"] for r in rows.values())}),flush=True)
    log.close()
    need(not pending and len(rows)==398 and set(member_pins)==set(wanted)
        and members==2760 and expanded==1576356417,"entire original archive and selected 398 cases")
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));pin=PIN(read(path))
                need(name in deps["files"] and pin==deps["files"][name]["identity"],"undeclared official VM input");loaded[name]=pin
    for path,pin in captured.items():need(PIN(path.read_bytes())==pin,"terminal input drift")
    observations=[rows[label] for label in order];complete=sum(r["complete_native_vm"] for r in observations);budget=sum(r["budget_exceeded"] for r in observations)
    result=dict(schema="hepta.runtime.source-map-indexed.official-vm-revalidation.v1",status="PASS",
        scope="original retained indexed observations under unchanged official VM limits and report",
        source=SOURCE,published_manifest=MANIFEST,original_qualification=QUALIFICATION,original_archive=ARCHIVE,
        qualifier=PIN(script),dependency_manifest=PIN(dependency_raw),hepta_loaded_inputs=loaded,
        selected_original_cases=398,complete_native_vm=complete,vm_budget_exceeded=budget,original_vm_ledger_checks=398,
        all_original_cases_completed=complete==398,all_completed_comparisons_equal=True,
        vm_steps_limit=10000000,vm_heap_limit=128<<20,original_budgets_overridden=False,
        historical_vm_steps_limit=60000000,historical_vm_heap_limit=160<<20,historical_vm_report_called=False,
        original_native_observations_retained=True,new_native_calls=0,new_rust_calls=0,
        archive_members=members,archive_expanded_bytes=expanded,archive_reference_files=member_pins,
        observations=observations,terminal_inputs_rechecked=True,
        production_qualified=False,public_route_registered=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","selected_original_cases","complete_native_vm","vm_budget_exceeded","original_vm_ledger_checks","new_native_calls","new_rust_calls")}),flush=True)
if __name__=="__main__":main()
