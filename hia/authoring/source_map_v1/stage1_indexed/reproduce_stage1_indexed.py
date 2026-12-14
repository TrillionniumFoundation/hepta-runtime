#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebuild indexed stage 1 and replay its complete owned-image gates from fixed packages."""
import argparse,hashlib,json,shutil,subprocess,sys,tarfile
from pathlib import Path,PurePosixPath
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
DEPENDENCIES={
 "indexed_package":("publication-manifest.json",6644,"194211b6ad9fe6d2d813f8415bfbdcc959bb413e33313dd335dbe0bfd469caf6"),
 "regular_stage1_package":("MANIFEST.json",9570,"a809bdb06f05b5a41e2831a90c525deaf4251a4c275cf51e961cde0a4d601acf"),
 "regular_report_package":("MANIFEST.json",7285,"acb37fbf209ff27d06c3766d775d9bc3d5ddc56860ddbdc51220028841c0dfed"),
 "indexed_report_package":("MANIFEST.json",10169,"6e286d1917a7339f2011771d942ff9fba6ad66a8c7178280e573870fbd938845"),
 "stage2_package":("MANIFEST.json",7793,"99b93353ab3236cb412bd7191b0575e99f84c791d0cdb59dce708526fc34fcca")}
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","compiler",*tuple(k.replace("_","-") for k in DEPENDENCIES),"output"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();package=Path(__file__).resolve().parent;captured={}
    for n in ("hepta","compiler",*DEPENDENCIES):setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve()
    need(not a.output.exists() and all(not a.output.is_relative_to(path) for path in
        (package,a.hepta,*[getattr(a,k) for k in DEPENDENCIES])),"fresh external output directory")
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes();pin=PIN(raw)
        need(path not in captured or captured[path]==pin,"input drift");captured[path]=pin;return raw
    def verify_package(root,name,expected=None):
        raw=read(root/name)
        if expected is not None:need(PIN(raw)==expected,"fixed package manifest "+str(root))
        document=json.loads(raw);need(isinstance(document,dict) and isinstance(document.get("files"),dict),"declared package manifest")
        if expected is None:need(document.get("status")=="PASS","successful current publication")
        for rel,pin in document["files"].items():
            path=PurePosixPath(rel);need(not path.is_absolute() and ".." not in path.parts and str(path)==rel,"declared package path")
            target=(root/rel).resolve(strict=True)
            need(target.is_relative_to(root) and PIN(read(target))==pin,"declared package bytes "+rel)
        return document,PIN(raw)
    manifest,manifest_pin=verify_package(package,"MANIFEST.json")
    need(manifest["schema"]=="hepta.runtime.source-map-stage1-indexed.publication.v1","component publication schema")
    docs={};dependency_pins={}
    for key,(name,size,sha) in DEPENDENCIES.items():
        docs[key],dependency_pins[key]=verify_package(getattr(a,key),name,dict(bytes=size,sha256=sha))
    compiler=read(a.compiler)
    need(PIN(compiler)==dict(bytes=646696,sha256="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"),"explicit development B3")
    linker=Path(shutil.which("ld")).resolve(strict=True)
    need(PIN(read(linker))["sha256"]=="54faa28157794020d1eca7766cfc2264953cb7015d99859434c9366e8c1df543","recorded original linker")
    second=a.stage2_package/"native/source-map-stage2-indexed.so";second_probe=a.stage2_package/"owned_application_probe.py"
    need(PIN(read(second))==dict(bytes=464144,sha256="9588fe8913176b90647878f3cc93f101f677a1fa3dadb431298820939a36097b")
        and PIN(read(second_probe))["sha256"]=="6ee45e343b53bc97035f5a39da729c329c445ee3a518ffa580fbe4ee8f68aa99","fixed second image and observer")
    a.output.mkdir(parents=True);extracted={};commands=[]
    def extract(archive,destination,select=None,expected_members=None,max_members=10000,max_expanded=2<<30):
        archive_pin=PIN(read(archive));destination.mkdir(parents=True,exist_ok=False)
        seen=set();found={};count=total=0
        with tarfile.open(archive,"r|gz") as tf:
            for item in tf:
                count+=1;total+=item.size;rel=PurePosixPath(item.name)
                need(item.isfile() and not rel.is_absolute() and ".." not in rel.parts
                    and str(rel)==item.name and "\\" not in item.name and item.name not in seen
                    and count<=max_members and 0<=item.size<=128<<20 and total<=max_expanded,"bounded regular archive")
                seen.add(item.name)
                if select is not None and not select(item.name):continue
                raw=tf.extractfile(item).read(item.size+1);need(len(raw)==item.size,"exact archive member length")
                if expected_members is not None:need(item.name in expected_members and PIN(raw)==expected_members[item.name],"archive member identity")
                target=destination/item.name;target.parent.mkdir(parents=True,exist_ok=True)
                with target.open("xb") as out:out.write(raw)
                found[item.name]=PIN(raw)
        if expected_members is not None:need(set(found)==set(expected_members),"complete reference member set")
        return dict(archive=archive_pin,members=count,expanded_bytes=total,selected_files=found)
    def combine(root,names,destination,expected):
        need(names and len(names)==len(set(names)),"archive parts")
        raw=b"".join(read(root/name) for name in names);need(PIN(raw)==expected,"complete fixed archive")
        with destination.open("xb") as out:out.write(raw)
        return destination
    def run(label,script,args):
        command=[sys.executable,"-I","-B",str(package/script),*map(str,args)]
        child=subprocess.run(command,capture_output=True,timeout=900)
        (a.output/(label+".stdout")).write_bytes(child.stdout);(a.output/(label+".stderr")).write_bytes(child.stderr)
        record=dict(label=label,command=command,returncode=child.returncode,stdout=PIN(child.stdout),stderr=PIN(child.stderr))
        commands.append(record);need(child.returncode==0,("reproduction stage",label,child.stderr.decode(errors="replace")))
        print(json.dumps({"stage":label,"status":"PASS"}),flush=True)

    run("core-reference","prepare_core_reference_v3.py",["--indexed-package",a.indexed_package,"--output",a.output/"core-reference"])
    need(PIN(read(a.output/"core-reference/MANIFEST.json"))==dict(bytes=687576,sha256="f5ea218bf7e014350ff017a2bbfa0c6a2f35810ef43cc2c9c3ceba8380f74053"),"identical actual archive-bound reference")
    regular=a.output/"regular-reference";regular.mkdir()
    for name in ("fixtures.tar.gz","upstream-native-cases.tar.gz"):
        archive=a.regular_report_package/"evidence"/name
        (regular/name).write_bytes(read(archive))
        select=None if name=="fixtures.tar.gz" else lambda n:n.endswith("/request/input.bin")
        extracted["regular-"+name]=extract(archive,regular/("fixtures" if name=="fixtures.tar.gz" else "upstream"),select)
    negative=a.output/"request-reference"
    extracted["request-refusals"]=extract(a.regular_stage1_package/"evidence/refusal-fixtures.tar.gz",negative)
    indexed_archive=docs["indexed_report_package"]["archives"]["fixtures"]
    indexed_archive_path=combine(a.indexed_report_package,indexed_archive["parts"],a.output/"indexed-fixtures.tar.gz",
        dict(bytes=4944291,sha256="b07548690a29afa4fcaabd58c79c2db9dfa1f963cadfd5f83bc1b3de6ff40245"))
    indexed=a.output/"indexed-fixtures"
    extracted["indexed-fixtures"]=extract(indexed_archive_path,indexed)
    need(extracted["indexed-fixtures"]["members"]==920 and extracted["indexed-fixtures"]["expanded_bytes"]==557835447,"original 40-fixture archive extent")
    old_native=a.stage2_package/"evidence/native-cases.tar.gz.part-000"
    need(PIN(read(old_native))==dict(bytes=300496,sha256="fc96d4d8914f1400f910894696f8889174ed2a51817551d9729d7574bf3f5e86"),"original second native archive")
    second_reference=a.output/"second-reference"
    selected={("%04d"%i) for i in range(40)}
    extracted["second-native-reference"]=extract(old_native,second_reference,lambda n:n.split("/")[0] in selected)
    need(extracted["second-native-reference"]["members"]==900 and len(extracted["second-native-reference"]["selected_files"])==240,"all 40 retained second-image native references")
    old_gate=read(a.stage2_package/"history/raw-100m-result.json")
    need(PIN(old_gate)==dict(bytes=160110,sha256="058e15e1f023e8f977a79fe958077f826562a2f0acd422ee5c736a004d266aaf"),"retained native reference manifest")
    (second_reference/"RESULT.json").write_bytes(old_gate)
    archive_record=json.loads(read(package/"evidence/ARCHIVES.json"))["archives"]["large-reference"]
    large_archive=combine(package,archive_record["parts"],a.output/"large-reference.tar.gz",archive_record["compressed"])
    large=a.output/"large-reference"
    extracted["large-reference"]=extract(large_archive,large,expected_members=archive_record["members"])
    need(extracted["large-reference"]["expanded_bytes"]==archive_record["expanded_bytes"],"large reference extent")
    run("author","author_stage1_indexed.py",["--hepta",a.hepta,"--components",package/"COMPONENTS.json","--output",a.output/"authored"])
    source=a.output/"authored/source_map_stage1_indexed_v1.hepta"
    need(source.read_bytes()==read(package/"source_map_stage1_indexed_v1.hepta"),"byte-identical authored source")
    need((a.output/"authored/COMPOSITION.json").read_bytes()==read(package/"COMPOSITION.json"),"identical full reverse-renaming proof")
    run("build","build_stage1_indexed.py",["--hepta",a.hepta,"--compiler",a.compiler,"--source",source,"--output",a.output/"native"])
    build_path=a.output/"native/BUILD.json";build=json.loads(build_path.read_bytes())
    need(build["source"]==manifest["source"] and build["image"]==manifest["image"] and build["object"]==manifest["object"],"identical source/object/linked image")
    shared=["--hepta",a.hepta,"--source",source,"--build",build_path,"--observer",package/"owned_application_probe.py"]
    second_args=["--second-image",second,"--second-observer",second_probe]
    run("chain","qualify_chain_v2.py",[*shared,"--fixtures",indexed,"--second-reference",second_reference,
        *second_args,"--output",a.output/"chain"])
    run("core","qualify_core_v3.py",[*shared,"--reference",a.output/"core-reference",
        "--request-reference",negative,"--output",a.output/"core"])
    run("additional","qualify_additional_v1.py",[*shared,"--reference",regular,
        "--binding",a.regular_stage1_package/"evidence/REFERENCE_BINDING.json","--large",large,
        *second_args,"--output",a.output/"additional"])
    results={k:json.loads((a.output/k/"RESULT.json").read_bytes()) for k in ("chain","core","additional")}
    chain,core,additional=(results[k] for k in ("chain","core","additional"))
    need(all(r["status"]=="PASS" and r["source"]==manifest["source"] and r["image"]==manifest["image"] for r in results.values()),"reproduction gates")
    need((chain["native_calls"],chain["complete_first_stage_native_vm"],chain["full_vm_budget_exceeded"],chain["original_vm_ledger_checks"])==(80,29,3,32),"full indexed chain scope")
    need((core["native_calls"],core["full_native_vm"],core["vm_budget_exceeded"],core["original_vm_ledger_checks"],
        core["vm_allocation_failure_cases"],core["vm_allocation_baseline_cases"])==(464,400,0,407,6,1),"full core/resource scope")
    need((additional["native_calls"],additional["complete_native_vm"],additional["vm_budget_exceeded"],additional["original_vm_ledger_checks"])==(60,22,1,23),"regular and large-boundary scope")
    need(all(r["original_rust_calls"]==0 for r in results.values()),"no fresh Rust")
    for path,pin in captured.items():need(PIN(path.read_bytes())==pin,"terminal input drift")
    result=dict(schema="hepta.runtime.source-map-stage1-indexed.public-reproduction.v1",status="PASS",
        initial_publication_manifest=manifest_pin,dependency_manifests=dependency_pins,
        source=build["source"],object=build["object"],image=build["image"],compiler=PIN(compiler),linker=PIN(read(linker)),
        second_image=PIN(read(second)),second_observer=PIN(read(second_probe)),second_image_rebuilt=False,
        commands=commands,extracted=extracted,gate_results={k:PIN((a.output/k/"RESULT.json").read_bytes()) for k in results},
        native_calls=604,complete_native_vm=451,additional_complete_resource_vm=7,vm_budget_exceeded=4,
        original_vm_ledger_checks=462,original_rust_calls=0,standalone_upstream_calls=0,
        source_object_image_byte_identical=True,component_budget_overrides=False,
        historical_second_vm_claims_inherited=False,production_qualified=False,public_route_registered=False,
        whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"REPRODUCTION.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","complete_native_vm","additional_complete_resource_vm","vm_budget_exceeded","original_vm_ledger_checks")}),flush=True)
if __name__=="__main__":main()
