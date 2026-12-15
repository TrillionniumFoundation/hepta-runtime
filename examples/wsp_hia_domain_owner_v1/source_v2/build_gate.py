# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One HIA domain-gate shared image, no native invocation or model work."""
import argparse
import copy
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from durable import checked,sha,verify_source,write_json,write_new

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--protocol-sha256",required=True)
    p.add_argument("--out",required=True,type=Path)
    a=p.parse_args()
    raw=(HERE/"PROTOCOL.json").read_bytes()
    protocol=verify_source(HERE,raw,a.protocol_sha256)
    import domain_contract as c
    if protocol["contract_constants"] != {k:str(v) for k,v in c.HIA_CONSTANTS.items()}:
        raise ValueError("integer constant pin differs")
    compiler=Path(protocol["compiler"]["root"])
    support=Path(protocol["support"]["root"])
    for name,pin in protocol["support"]["files"].items():
        checked(support/name,pin,262144)
    def git(*args):
        return subprocess.check_output(["git",*args],cwd=compiler,timeout=10).decode().strip()
    if git("rev-parse","HEAD")!=c.COMPILER_COMMIT:
        raise ValueError("fixed compiler HEAD differs")
    if git("rev-parse","HEAD^{tree}")!=protocol["compiler"]["tree"]:
        raise ValueError("fixed compiler tree differs")
    if git("status","--porcelain","--untracked-files=all","--",
           "hepta","tools","docs","pyproject.toml"):
        raise ValueError("compiler tracked namespace is dirty")
    out=a.out
    if not out.is_dir() or list(out.iterdir()):
        raise ValueError("owner-created empty output directory required")
    start=time.monotonic()
    calls=returned=0
    try:
        write_json(out/"STARTED.json",{
            "schema":"wsp-domain-gate-build-start-v1",
            "protocol_sha256":a.protocol_sha256,"native_calls":0,
            "compiler_commit":c.COMPILER_COMMIT,"no_retry":True})
        sys.path.insert(0,str(support))
        from author_support import compile_new,tools
        author=tools(compiler)
        authored,names,proof=compile_new(author,
            (support/"upstream/finite_binary64.hepta").read_bytes(),
            {"load":"f1","put":"f3"},(HERE/"owner_gate.pseudo").read_text(),
            c.HIA_CONSTANTS,"wsp_domain_owner_gate_v1")
        original=author[3](authored).as_dict()
        document=copy.deepcopy(original)
        rename={fn["name"]:"wspdomv1_"+fn["name"] for fn in document["functions"]}
        for fn in document["functions"]:
            fn["name"]=rename[fn["name"]]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"]=="call":
                        op["attrs"]["function"]=rename[op["attrs"]["function"]]
        image_source=author[4](document).encode()
        if author[3](image_source).as_dict()!=document:
            raise ValueError("HIA source roundtrip differs")
        inverse={v:k for k,v in rename.items()}
        restored=copy.deepcopy(document)
        for fn in restored["functions"]:
            fn["name"]=inverse[fn["name"]]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"]=="call":
                        op["attrs"]["function"]=inverse[op["attrs"]["function"]]
        if restored!=original:
            raise ValueError("namespace inverse changed instructions")
        entry=rename[names["entry"]]
        if entry!="wspdomv1_f9":
            raise ValueError("closed entry function numbering differs")
        proof["namespace_mapping"]=rename
        proof["namespace_inverse_ast_exact"]=True
        write_new(out/"owner_gate.hepta",image_source)
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import build_program_machine
        program=assemble_program(image_source)
        if time.monotonic()-start>120:
            raise TimeoutError("120s pre-emission acceptance deadline")
        write_json(out/"EMISSION_INTENT.json",{
            "shared_build_calls_upper_bound":1,"native_calls":0,
            "includes_internal_object_and_link":True,"no_retry":True})
        calls=1
        built=build_program_machine(program,out/"owner_gate.so",kind="shared",
            foreign_buffer_exports=((entry,c.FOREIGN_MAX_EXTENT),))
        returned=1
        image=(out/"owner_gate.so").read_bytes()
        if (not built["claims"]["direct_machine_code"]
                or built["claims"]["fallback_used"]
                or built["artifact_sha256"]!=sha(image)
                or [list(x) for x in built["foreign_buffer_exports"]]!=[[entry,2048]]):
            raise ValueError("direct shared image or full ABI identity differs")
        if len(image)>4194304 or time.monotonic()-start>120:
            raise ValueError("fixed build output/acceptance budget exceeded")
        record={
            "schema":"wsp-domain-gate-build-result-v1",
            "status":"BUILT_NOT_QUALIFIED","protocol_sha256":a.protocol_sha256,
            "compiler_commit":c.COMPILER_COMMIT,"entry":entry,
            "image":{"bytes":len(image),"sha256":sha(image)},
            "authoring_proof":proof,"build":built,
            "shared_build_calls_upper_bound":calls,"shared_build_calls_returned":returned,
            "native_calls":0,"old_kernel_calls":0,"model_calls":0,"DP_calls":0,
            "solver_calls":0,"python":platform.python_version(),
            "cpu_affinity":sorted(os.sched_getaffinity(0)),
            "acceptance_wall_seconds":time.monotonic()-start}
        write_json(out/"BUILD.json",record)
        files={name:{"bytes":len((out/name).read_bytes()),"sha256":sha((out/name).read_bytes())}
               for name in ("owner_gate.hepta","owner_gate.so","BUILD.json")}
        binding={"schema":"wsp-domain-gate-build-binding-v1",
            "protocol_sha256":a.protocol_sha256,"compiler_commit":c.COMPILER_COMMIT,
            "entry":entry,"files":files,"native_calls":0,
            "qualification_started":False}
        pin=write_json(out/"BUILD_BINDING.json",binding)
        print(json.dumps({"status":"BUILT_NOT_QUALIFIED","binding":pin,
            "entry":entry,"image":record["image"],"native_calls":0},sort_keys=True))
    except BaseException as e:
        write_json(out/"FAILURE.json",{"schema":"wsp-domain-gate-build-failure-v1",
            "error_type":type(e).__name__,"error":str(e)[:4096],
            "shared_build_calls_upper_bound":calls,"shared_build_calls_returned":returned,
            "native_calls":0,"no_retry":True})
        raise

if __name__=="__main__":
    main()
