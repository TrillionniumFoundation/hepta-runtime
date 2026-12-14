#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build indexed stage 2 using the fixed B3 and original closed allocator ELF profile."""
import argparse,hashlib,json,sys
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def require(ok,msg):
    if not ok:raise AssertionError(msg)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","compiler","source","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in ("hepta","compiler","source"):setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve();here=Path(__file__).resolve().parent
    raw=(here/"HEPTA_INPUTS.json").read_bytes()
    require(PIN(raw)["sha256"]=="01d4c3461dd8faee29c0d470f5c8483d1741a6af43d70be39f6ba4a850d07d27","Hepta manifest identity")
    deps=json.loads(raw)
    require(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==51,"fixed dependency scope")
    for name,row in deps["files"].items():
        path=(a.hepta/name).resolve(strict=True)
        require(path.is_relative_to(a.hepta) and PIN(path.read_bytes())==row["identity"],"official file differs: "+name)
    compiler=a.compiler.read_bytes()
    require(PIN(compiler)==dict(bytes=646696,sha256="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"),"explicit B3 identity")
    source=a.source.read_bytes();require(source.startswith(b"hia-asm.v1 hepta.hia.program.v9 selfhost_elf\n"),"owned ELF profile required")
    a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.hepta))
    from tools.qualify_hia_selfhost import compile_stage,observe_native_tool
    from tools.qualify_hia_selfhost_owned_elf import inspect_owned_object
    obj,receipt=compile_stage(a.output,"source-map-stage2-indexed",a.compiler,source,output_extension=".o")
    require(receipt["status"]=="returned" and receipt["abi_status"]==0 and receipt["source_unchanged"]
            and receipt["forbidden_compiler_modules_loaded"]==[],"native compiler did not return cleanly")
    inventory=inspect_owned_object(obj.read_bytes())
    require(inventory["exports"]==["f0"] and inventory["undefined_symbols"]==["calloc","free"],"closed object imports")
    linked=a.output/"source-map-stage2-indexed.so"
    link=observe_native_tool(a.output,"source-map-stage2-indexed-link","ld",["-m","elf_x86_64","-shared","-z","defs",
        "-z","noexecstack","-z","relro","-z","now","--build-id=none",obj,"-lc","-o",linked])
    require(link["returncode"]==0,"ordinary closed libc link failed")
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));identity=PIN(path.read_bytes())
                require(name in deps["files"] and identity==deps["files"][name]["identity"],"undeclared build module: "+name)
                loaded[name]=identity
    require(a.source.read_bytes()==source and a.compiler.read_bytes()==compiler,"terminal source/compiler drift")
    result=dict(schema="hepta.runtime.source-map-stage2-indexed.build.v1",status="PASS",source=PIN(source),
        compiler=PIN(compiler),compiler_path=str(a.compiler),compiler_development_only=True,
        source_path=str(a.source),object=PIN(obj.read_bytes()),object_path=str(obj),
        image=PIN(linked.read_bytes()),image_path=str(linked),receipt=receipt,object_inventory=inventory,
        linker=link,hepta_commit=deps["commit"],hepta_loaded_inputs=loaded,
        build_script=PIN(Path(__file__).read_bytes()),fresh_compiler_cold_replay=False,
        public_route_registered=False,production_qualified=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"BUILD.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","source","object","image","image_path")},sort_keys=True),flush=True)
if __name__=="__main__":main()
