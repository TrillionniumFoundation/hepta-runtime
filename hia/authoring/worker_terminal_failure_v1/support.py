# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Development-only native compiler and sealed diagnostic execution transport."""
from __future__ import annotations
import ast
import ctypes
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import types

import source_profiles

COMPILER_SHA=source_profiles.selected()["compiler_image_sha256"]
COMPILER_SOURCE_SHA=source_profiles.selected()["compiler_source_sha256"]
LOADER_SHA="c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f"
SOURCE_PATH="hia/native/worker_terminal_failure_policy_v1.hepta"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def require(value,message):
    if not value:
        raise ValueError(message)

def load_author(runtime):
    path=runtime/"hia/authoring/worker_terminal_failure_v1/author.py"
    spec=importlib.util.spec_from_file_location("terminal_failure_author",path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def loader(runtime,compiler_sha=COMPILER_SHA):
    source_profiles.compiler_profile(compiler_sha)
    require(not sys.flags.optimize,"native qualification requires assertions")
    path=runtime/"hia/authoring/public_process_wait_v1/diagnose_native.py"
    raw=path.read_bytes()
    require(len(raw)==28217 and sha(raw)==LOADER_SHA,"complete diagnostic loader differs")
    old=b"COMPILER_SHA = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'"
    new=("COMPILER_SHA = '"+compiler_sha+"'").encode()
    require(raw.count(old)==1 and new not in raw,"diagnostic compiler pin anchor differs")
    derived=raw.replace(old,new,1)
    require(derived.replace(new,old,1)==raw,"diagnostic loader inverse differs")
    guards=lambda source:[ast.dump(node) for node in ast.walk(ast.parse(source))
                          if isinstance(node,(ast.Assert,ast.Raise))]
    require(guards(raw)==guards(derived),"diagnostic loader guards changed")
    module=types.ModuleType("terminal_failure_diagnostic_loader")
    module.__file__="<development-terminal-loader>"
    exec(compile(derived,module.__file__,"exec",dont_inherit=True),module.__dict__)
    return module

def compile_candidate(runtime,hepta,bootstrap,output,source_profile=source_profiles.CURRENT):
    selected=source_profiles.selected(source_profile)
    compiler_sha=selected["compiler_image_sha256"]
    compiler_source_sha=selected["compiler_source_sha256"]
    require(not sys.flags.optimize,"native qualification requires assertions")
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    source=(runtime/SOURCE_PATH).read_bytes()
    require(load_author(runtime).generate(hepta)==source,"tracked HIA source differs from author")
    compiler_source=(hepta/"examples/hia_bootstrap/selfhost.hepta").read_bytes()
    require(len(compiler_source)==selected["compiler_source_bytes"] and sha(compiler_source)==compiler_source_sha,"compiler source differs")
    for index,label in enumerate(("B1","B2","B3")):
        raw=(bootstrap/(label+".image.bin")).read_bytes()
        receipt=json.loads((bootstrap/(label+".receipt.json")).read_text())
        full=(bootstrap/(label+".output.bin")).read_bytes()
        require(len(raw)==selected["compiler_image_bytes"] and sha(raw)==compiler_sha,"development compiler image differs")
        require((bootstrap/(label+".input.bin")).read_bytes()==compiler_source,"bootstrap input differs")
        require(len(full)==1<<20 and full[:len(raw)]==raw and sha(full)==receipt["output_sha256"],"bootstrap full output differs")
        require(receipt["status"]=="returned" and type(receipt["abi_status"]) is int
            and receipt["abi_status"]==0 and receipt["source_unchanged"] is True
            and receipt["forbidden_compiler_modules_loaded"]==[]
            and receipt["input_sha256"]==compiler_source_sha
            and receipt["produced_sha256"]==compiler_sha
            and receipt["produced_bytes"]==receipt["core_u32"]==receipt["result_u64"]==len(raw),"bootstrap receipt differs")
        if index:
            require(receipt["artifact_sha256"]==receipt["image_sha256"]==compiler_sha,"bootstrap predecessor differs")
    sys.path.insert(0,str(hepta))
    from tools import qualify_hia_selfhost as compiler
    before=compiler.source_manifest()
    source_path=output/"source.hepta"
    source_path.write_bytes(source)
    image,receipt=compiler.compile_stage(output,"policy",bootstrap/"B3.image.bin",source)
    row={"source":str(source_path),"source_sha256":sha(source),"image":str(image),
        "image_sha256":sha(image.read_bytes()),"compile_receipt":str(output/"policy.receipt.json")}
    require(compiler.source_manifest()==before and (runtime/SOURCE_PATH).read_bytes()==source,"source changed during compile")
    document={"schema":"hepta.runtime.worker-terminal-failure.native-development.v1",
        "source_profile":source_profile,"compiler_sha256":compiler_sha,
        "row":row,"compiler_source_manifest":before,"compiler_checkout":compiler.checkout_identity(),
        "development_fixed_point":True,"cold_qualified":False,"default_route_enabled":False,
        "installed_release_lease_consumed":False,"successful_consumer_changed":False}
    path=output/"native.json"
    path.write_text(json.dumps(document,sort_keys=True,indent=2)+"\n")
    return path

class Native:
    def __init__(self,runtime,manifest):
        self.loader=loader(runtime)
        self.inputs=self.loader.Inputs()
        document=json.loads(self.inputs.read(manifest))
        require(document["schema"]=="hepta.runtime.worker-terminal-failure.native-development.v1","development manifest differs")
        require(document["cold_qualified"] is False and document["default_route_enabled"] is False,"development scope differs")
        compiler_sha=document.get("compiler_sha256",source_profiles.selected(source_profiles.HISTORICAL)["compiler_image_sha256"])
        self.loader=loader(runtime,compiler_sha)
        self.row=document["row"]
        require(self.inputs.read(runtime/SOURCE_PATH)==self.inputs.read(self.row["source"]),"native source differs from checkout")
        self.image=self.loader.Image(self.row,self.inputs)
        self.pin=self.row["source_sha256"]
        self.calls=0

    def once(self,wire,capacity=320,workspace=64):
        out,work=self.loader.Buffer(capacity),self.loader.Buffer(workspace)
        try:
            ctypes.memset(out.address,0xa5,out.size)
            ctypes.memset(work.address,0x5a,work.size)
            returned=self.image.call(wire,out,work)
            self.calls+=1
            raw=out.read()
            require(work.read()==b"\x5a"*workspace,"stateless native policy modified workspace")
            if returned==256:
                require(raw[256:]==b"\xa5"*(capacity-256),"native policy changed output tail")
                return returned,raw[:256]
            require(returned==0xfffffffd and raw==b"\xa5"*capacity,"native policy ABI refusal differs")
            return returned,b""
        finally:
            out.close()
            work.close()

    def close(self):
        try:
            self.inputs.recheck()
        finally:
            self.image.close()

if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","bootstrap","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--source-profile",choices=tuple(source_profiles.SOURCE_PROFILES),default=source_profiles.CURRENT)
    args=parser.parse_args()
    print(compile_candidate(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True),
        args.bootstrap.resolve(strict=True),args.output.absolute(),args.source_profile))
