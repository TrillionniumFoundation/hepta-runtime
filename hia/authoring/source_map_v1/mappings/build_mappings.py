#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile only the sealed pure source-map HIA module with the pinned B3 image."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

PINNED_COMPILER_SHA256 = "6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","compiler","generated","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise ValueError("run with -I -B")
    a.output.mkdir(parents=True,exist_ok=False)
    hepta=a.hepta.resolve(strict=True)
    compiler=a.compiler.resolve(strict=True)
    compiler_raw=compiler.read_bytes()
    if identity(compiler_raw)!={"bytes":646696,"sha256":PINNED_COMPILER_SHA256}:
        raise ValueError("fixed development compiler identity differs")
    source=a.generated/"source_map_mappings_v1.hepta"
    raw=source.read_bytes()
    composition=json.loads((a.generated/"source_map_mappings_v1_composition.json").read_bytes())
    if identity(raw)!=composition["source"]:
        raise ValueError("HIA source and composition differ")
    sys.path.insert(0,str(hepta))
    from tools.qualify_hia_selfhost import compile_stage
    image,receipt=compile_stage(a.output,"source-map-mappings",compiler,raw)
    if receipt["status"]!="returned" or receipt["abi_status"]!=0:
        raise ValueError("native compiler did not return normally")
    if not receipt["source_unchanged"] or receipt["forbidden_compiler_modules_loaded"]:
        raise ValueError("native compilation custody differs")
    if compiler.read_bytes()!=compiler_raw or source.read_bytes()!=raw:
        raise ValueError("pinned input changed")
    report={"schema":"hepta.runtime.source-map-mappings-build.v1",
            "source":identity(raw),"image":identity(image.read_bytes()),
            "image_path":str(image),"compiler":identity(compiler_raw),
            "compiler_path":str(compiler),"receipt":receipt,
            "compiler_development_only":True,"public_route_registered":False,
            "public_route_qualified":False,"whole_runtime_replaced":False,
            "production_activated":False,"old_stack_removal_qualified":False}
    (a.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:report[k] for k in ("source","image","compiler","image_path")},sort_keys=True))

if __name__=="__main__":
    main()
