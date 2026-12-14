#!/usr/bin/env python3
"""Finite official-commit rebuild of three already-qualified pure HIA parsers."""
from pathlib import Path
import hashlib,json,sys
ROOT=Path(__file__).resolve().parent
HEPTA=ROOT/"Hepta"
COMPILER=Path("/home/qq/hia-runtime-network-8a2b/native-compiler-v2/B3.image.bin")
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def require(value,message):
    if not value: raise ValueError(message)
def main():
    require(sys.flags.isolated and sys.dont_write_bytecode,"run with -I -B")
    approved=json.loads((ROOT/"OFFICIAL_INPUTS.json").read_bytes())
    components=json.loads((ROOT/"COMPONENTS.json").read_bytes())
    require([x["name"] for x in components]==["mappings","content","query"],"fixed parser set differs")
    compiler_raw=COMPILER.read_bytes()
    require(PIN(compiler_raw)=={"bytes":646696,"sha256":"6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"},"explicit B3 differs")
    for name,pin in approved["files"].items():
        require(PIN((HEPTA/name).read_bytes())==pin["identity"],"fixed overlay input differs: "+name)
    sys.path.insert(0,str(HEPTA))
    from tools.qualify_hia_selfhost import compile_stage
    results=[]
    for component in components:
        label=component["name"]
        source=Path(component["source_path"])
        original_image=Path(component["image_path"])
        raw=source.read_bytes()
        previous=original_image.read_bytes()
        require(PIN(raw)==component["source"] and PIN(previous)==component["image"],"qualified component changed: "+label)
        destination=ROOT/("native-"+label)
        destination.mkdir(exist_ok=False)
        image,receipt=compile_stage(destination,"source-map-"+label,COMPILER,raw)
        require(receipt["status"]=="returned" and receipt["abi_status"]==0,label+": original native compiler guard did not return")
        require(receipt["source_unchanged"] and receipt["forbidden_compiler_modules_loaded"]==[],label+": native input custody differs")
        produced=image.read_bytes()
        require(produced==previous,label+": official-overlay image differs")
        require(source.read_bytes()==raw and original_image.read_bytes()==previous,label+": qualified source or old image changed")
        result={"component":label,"source":PIN(raw),"image":PIN(produced),"image_path":str(image),
                "prior_qualified_image":str(original_image),"byte_identical_to_prior_qualified_image":True,"receipt":receipt}
        results.append(result)
        (destination/"BUILD.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"component":label,"status":"PASS","image":PIN(produced),"byte_identical":True},sort_keys=True),flush=True)
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(HEPTA):
                name=str(path.relative_to(HEPTA))
                require(name in approved["files"],"unapproved overlay import: "+name)
                identity=PIN(path.read_bytes())
                require(identity==approved["files"][name]["identity"],"loaded official input changed")
                loaded[name]=identity
    for name,pin in approved["files"].items():
        require(PIN((HEPTA/name).read_bytes())==pin["identity"],"terminal overlay input changed")
    require(COMPILER.read_bytes()==compiler_raw,"explicit B3 changed")
    report={"schema":"hepta.source-map.official09-rebuild.v1","status":"PASS",
            "hepta_commit":"09b54a915d22d268cb8912600b91783923da9c87","overlay":str(HEPTA),
            "compiler":PIN(compiler_raw),"compiler_path":str(COMPILER),
            "results":results,"hepta_loaded_inputs":loaded,"rebuild_driver":PIN(Path(__file__).read_bytes()),
            "components_manifest":PIN((ROOT/"COMPONENTS.json").read_bytes()),
            "official_inputs_manifest":PIN((ROOT/"OFFICIAL_INPUTS.json").read_bytes()),"approved_overlay_files":len(approved["files"]),
            "official_helper_bytes_unchanged":True,"native_guard_and_budget_overrides":False,
            "selected_production_compiler_changed":False,"corpus_rerun":False,
            "public_route_registered":False,"production_activated":False,
            "whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (ROOT/"BUILD.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"PASS","components":len(results),"loaded_inputs":loaded},sort_keys=True),flush=True)
if __name__=="__main__": main()
