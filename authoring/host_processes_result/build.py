#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fresh-build all five HIA result pipeline images with one admitted compiler tuple."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
PINS={"serde_error":"14eea1ebc4bd12cb10e961d61bea58dded9befb15a3c67191fe6301577bc00e9",
      "serde_json":"ef9dd3a567acf523257c4245c022b8cefa9b3ddb83075e826f129b1a1f341d18"}
NAMES=["host_processes_result","host_processes_result_pretty","host_processes_result_error","serde_error","serde_json"]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold-receipt","compiler-adapter","source","output"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--compiler-adapter-sha256",required=True)
    a=p.parse_args();source=a.source.resolve(strict=True);adapter=a.compiler_adapter.resolve(strict=True)
    captured={p:p.read_bytes() for p in [Path(__file__),adapter,a.cold_receipt.resolve(strict=True)]}
    for name in NAMES:
        path=source/(name+".hepta");captured[path]=path.read_bytes()
        if name in PINS:
            if SHA(captured[path])!=PINS[name]:raise ValueError("retained JSON owner differs")
        else:
            composition=source/(name+"_composition.json");captured[composition]=composition.read_bytes()
            proof=json.loads(captured[composition])
            if proof["source"]!={"bytes":len(captured[path]),"sha256":SHA(captured[path])}:
                raise ValueError("author source binding differs")
            if not proof["imports_inverse_ast_exact"]:raise ValueError("source inverse missing")
    if SHA(captured[adapter])!=a.compiler_adapter_sha256:raise ValueError("compiler adapter differs")
    output=a.output.absolute();output.mkdir(parents=True,exist_ok=False)
    sys.path.insert(0,str(adapter.parent))
    spec=importlib.util.spec_from_file_location("host_processes_result_compiler",adapter)
    module=importlib.util.module_from_spec(spec)
    exec(compile(captured[adapter],str(adapter),"exec"),module.__dict__)
    compiler=module.CurrentServiceCompiler(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.cold_receipt.resolve(strict=True),output)
    modules={}
    for name in NAMES:
        path=source/(name+".hepta")
        # This admitted compiler accepts one compile profile. Its six-buffer
        # runtime manifests independently admit 256MiB workspace and128MiB I/O.
        profile="history.v1"
        manifest_path=Path(compiler.compile(name.replace("_","-"),path,standalone=None,buffer_profile=profile))
        mraw=manifest_path.read_bytes();manifest=json.loads(mraw)
        if manifest["buffer_profile"]!=profile:
            raise ValueError("compiled profile differs")
        if manifest["source_sha256"]!=SHA(captured[path]) or (manifest_path.parent/manifest["source"]).read_bytes()!=captured[path]:
            raise ValueError("compiled source differs")
        image_path=manifest_path.parent/manifest["image"];image=image_path.read_bytes()
        if SHA(image)!=manifest["image_sha256"]:raise ValueError("compiled image differs")
        modules[name]=dict(source_sha256=SHA(captured[path]),manifest=str(manifest_path),manifest_sha256=SHA(mraw),
            image=str(image_path),image_sha256=SHA(image),image_bytes=len(image),buffer_profile=profile)
        print(json.dumps({"completed":name,**modules[name]},sort_keys=True),flush=True)
    compiler._recheck()
    for path,raw in captured.items():
        if path.read_bytes()!=raw:raise ValueError("build input changed: "+str(path))
    report=dict(schema="hepta.runtime.host-processes-result.build.v1",modules=modules,
        compiler_adapter_sha256=SHA(captured[adapter]),cold_sha256=SHA(captured[a.cold_receipt.resolve(strict=True)]),
        build_script_sha256=SHA(captured[Path(__file__)]),captured_inputs_rechecked=True,public_registered=False)
    (output/"build.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
