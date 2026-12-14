#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the pure HIA source-map regular-map JSON and declaration admission with an explicitly pinned development compiler."""
import argparse, hashlib, json
from pathlib import Path
import sys

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "isolated -I -B without optimization required")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta", "compiler", "source", "output"):
        p.add_argument("--"+n, type=Path, required=True)
    a=p.parse_args()
    a.hepta=a.hepta.resolve(strict=True)
    a.compiler=a.compiler.resolve(strict=True)
    a.source=a.source.resolve(strict=True)
    image=a.compiler.read_bytes()
    require(pin(image)=={"bytes":646696,"sha256":"6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"},
            "development compiler identity differs")
    source=a.source.read_bytes()
    a.output.mkdir(parents=True,exist_ok=False)
    sys.path.insert(0,str(a.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    output,receipt=compile_stage(a.output,"source-map-admission",a.compiler,source)
    require(receipt["status"]=="returned" and receipt["abi_status"]==0
            and receipt["source_unchanged"] and receipt["forbidden_compiler_modules_loaded"]==[],
            "native compilation did not finish cleanly")
    require(a.source.read_bytes()==source and a.compiler.read_bytes()==image,"build input drift")
    inputs={}
    for module in list(sys.modules.values()):
        f=getattr(module,"__file__",None)
        if f:
            path=Path(f).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                inputs[str(path.relative_to(a.hepta))]=pin(path.read_bytes())
    report={"schema":"hepta.runtime.source-map-admission.build.v1","status":"PASS",
            "source":pin(source),"compiler":pin(image),"compiler_development_only":True,
            "compiler_path":str(a.compiler),"source_path":str(a.source),
            "image":pin(output.read_bytes()),"image_path":str(output),"receipt":receipt,
            "build_script":pin(Path(__file__).read_bytes()),"hepta_loaded_inputs":inputs,
            "fresh_compiler_cold_replay":False,"public_route_registered":False,
            "whole_runtime_replaced":False,"production_qualified":False,
            "old_stack_removal_qualified":False}
    (a.output/"BUILD.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:report[k] for k in ("status","source","image","image_path")},sort_keys=True))
if __name__=="__main__":
    main()

