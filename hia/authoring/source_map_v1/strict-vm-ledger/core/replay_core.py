#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind five published native-case archives and replay the original strict VM."""
import argparse,hashlib,json,subprocess,sys,tarfile
from pathlib import Path,PurePosixPath
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
GIT=lambda b:hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    here=Path(__file__).resolve().parent
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","packages","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();a.hepta=a.hepta.resolve(strict=True);a.packages=a.packages.resolve(strict=True)
    root=a.output.absolute();root.mkdir(parents=True,exist_ok=False)
    specs=json.loads((here/"INPUTS.json").read_bytes())
    for s in specs:
        for field,target in (("source_path","package_source"),("image_path","package_image"),("gate_path","package_gate"),("archive_path","package_archive")):
            path=(a.packages/s[target]).resolve(strict=True)
            require(path.is_relative_to(a.packages),"component path escaped package")
            s[field]=str(path)
    strict=here/"strict_vm_replay.py"
    require(PIN(strict.read_bytes())["sha256"]=="e1bc5803a8b911865af59beeedf6b2cad7f576061c0a08236746661f03f0275a","strict replay script identity")
    hepta=a.hepta
    ledger=here/"HEPTA_LEDGER_INPUTS.json"
    components={s["name"]:s for s in specs};source_dir=root/"sources";source_dir.mkdir()
    originals=root/"originals";originals.mkdir();catalog_dir=root/"catalogs";catalog_dir.mkdir()
    bindings=[];catalogs=[]
    for name,s in components.items():
        source=Path(s["source_path"]).read_bytes();image=Path(s["image_path"]).read_bytes()
        require(PIN(source)==s["source"] and PIN(image)==s["image"],name+": source/image")
        (source_dir/(name+".hepta")).write_bytes(source)
    for s in specs:
        name=s["name"]
        raw=Path(s["gate_path"]).read_bytes();require(GIT(raw)==s["gate"],name+": published gate")
        gate=json.loads(raw);require(gate["status"]=="PASS",name+": retained gate incomplete")
        gate_path=originals/(name+".json");gate_path.write_bytes(raw)
        archive_path=Path(s["archive_path"]);packed=archive_path.read_bytes()
        require(GIT(packed)==s["archive"],name+": published archive")
        observations=gate.get("rows",gate.get("observations"));selected=[]
        for index,row in enumerate(observations):
            vm=row.get("independent_vm",row.get("vm_compared",row.get("vm_complete_buffers_compared")))
            require(type(vm) is bool,name+": VM candidate flag")
            if not vm:continue
            component=row.get("component",name);require(component in components,name+": component")
            case=("%04d"%index) if name in ("content","request") else row["case"]
            require(PurePosixPath(case).name==case and case not in (".",".."),name+": private case path")
            selected.append({"id":"%04d"%index,"case":case,"component":component,"record":row})
        require(len(selected)==s["expected"],name+": candidate completeness")
        required={}
        for item in selected:
            receipt="native.stdout" if name in ("query","admission") else "stdout.log"
            for filename in ("input.bin","output.bin","workspace.bin",receipt):
                member=item["case"]+"/"+filename
                require(member not in required,name+": duplicated archive member")
                required[member]=(item,"stdout.log" if filename==receipt else filename)
        references=root/"references"/name;references.mkdir(parents=True)
        found=set();copied=[]
        with tarfile.open(archive_path,"r:gz") as archive:
            all_names=set()
            for member in archive:
                path=PurePosixPath(member.name)
                require(not path.is_absolute() and ".." not in path.parts and member.name not in all_names,name+": archive path")
                all_names.add(member.name)
                require(member.isfile() or member.isdir(),name+": archive link or special member")
                if member.name not in required:continue
                require(member.isfile() and member.size<=64<<20,name+": bounded regular case")
                item,filename=required[member.name];data=archive.extractfile(member).read()
                require(len(data)==member.size,name+": member extent")
                directory=references/item["id"];directory.mkdir(exist_ok=True);destination=directory/filename
                destination.write_bytes(data);found.add(member.name)
                copied.append({"member":member.name,"destination":str(destination.relative_to(root)),"identity":PIN(data)})
        require(found==set(required),name+": archive omitted selected buffers")
        groups={}
        for item in selected:
            old=item["record"];component=item["component"];directory=references/item["id"]
            native_raw=(directory/"stdout.log").read_bytes();native=json.loads(native_raw)
            for file,key in (("input.bin","input"),("output.bin","output"),("workspace.bin","workspace")):
                require(PIN((directory/file).read_bytes())==old[key],name+": original buffer differs")
            if "native_receipt" in old:require(PIN(native_raw)==old["native_receipt"],name+": retained receipt differs")
            code=old.get("code",old.get("core_u32"))
            require(native["abi_status"]==0 and 0<=native["core_u32"]<=0xffffffff and native["core_u32"]==code,name+": native return")
            if name=="mappings":
                require(native["status"]=="returned"
                    and native["runner_sha256"]=="924913cb8cf1bd21eeeba431f14ec92cb330344444f1ac39a196097d223bf473"
                    and native["hia_source_sha256"]==s["source"]["sha256"]
                    and native["image_sha256"]==s["image"]["sha256"],name+": original fixed observer")
            else:
                require(native["result_u64"]==code and native["artifact_sha256"]==components[component]["image"]["sha256"],name+": guarded observer")
            require(native["source_unchanged"] and native["forbidden_compiler_modules_loaded"]==[],name+": original isolation")
            normalized={"label":old.get("label",old.get("case")),"code":code,"independent_vm":True,
                "input":old["input"],"output":old["output"],"workspace":old["workspace"],"native_receipt":PIN(native_raw),
                "original_reference":{"published_gate":s["gate"],"record_index":int(item["id"]),"record":old}}
            groups.setdefault(component,[]).append({"id":item["id"],"directory":str(directory),"record":normalized})
        binding={"name":name,"published_gate_git":s["gate"],"published_archive_git":s["archive"],
            "gate":PIN(raw),"archive":PIN(packed),"candidate_cases":len(selected),"copied_files":copied}
        bindings.append(binding)
        for component,rows in groups.items():
            identity=name+"--"+component;cat={"schema":"hepta.runtime.strict-vm-retained-catalog.v1",
                "source":components[component]["source"],"image":components[component]["image"],
                "legacy_fixed_mappings_receipt":name=="mappings","expected_candidates":len(rows),"gates":[{"path":str(gate_path),"identity":PIN(raw)},
                {"path":str(archive_path),"identity":PIN(packed)}],"rows":rows}
            path=catalog_dir/(identity+".json");path.write_text(json.dumps(cat,sort_keys=True,indent=2)+"\n")
            catalogs.append((identity,name,component,path,len(rows)))
    (root/"BINDINGS.json").write_text(json.dumps(bindings,sort_keys=True,indent=2)+"\n")
    summaries=[]
    for identity,name,component,path,count in catalogs:
        output=root/"results"/identity
        command=[sys.executable,"-I","-B",str(strict),"--hepta",str(hepta),"--source",str(source_dir/(component+".hepta")),
            "--catalog",str(path),"--ledger-manifest",str(ledger),"--output",str(output)]
        print(json.dumps({"begin":identity,"candidate_cases":count}),flush=True)
        child=subprocess.run(command,capture_output=True,timeout=1800)
        (root/(identity+".stdout")).write_bytes(child.stdout);(root/(identity+".stderr")).write_bytes(child.stderr)
        require(child.returncode==0,identity+": strict VM failed: "+child.stderr.decode(errors="replace"))
        raw=(output/"RESULT.json").read_bytes();result=json.loads(raw)
        require(result["candidate_cases"]==count and result["new_native_calls"]==result["new_original_rust_calls"]==0,identity+": accounting")
        row={"group":identity,"gate":name,"component":component,"result":PIN(raw),"candidate_cases":count,
            "complete_native_vm_buffers":result["complete_native_vm_buffers"],"budget_exclusions":result["budget_exclusions"]}
        summaries.append(row);print(json.dumps(row),flush=True)
    result={"schema":"hepta.runtime.five-core-strict-vm.v1","status":"PASS","groups":summaries,
        "candidates":sum(r["candidate_cases"] for r in summaries),"complete_native_vm_buffers":sum(r["complete_native_vm_buffers"] for r in summaries),
        "new_native_calls":0,"new_original_rust_calls":0,"original_sources_images_changed":False,
        "original_gates_rewritten":False,"compiler_invoked":False,"limits":{"steps":10000000,"heap_bytes":128<<20,"depth":128},
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    require(result["candidates"]==1835,"five original gate counts")
    (root/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result),flush=True)
if __name__=="__main__":main()
