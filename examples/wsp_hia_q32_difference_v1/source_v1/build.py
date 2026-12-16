# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One create-only direct HIA build, no native call. Requires separate reviewed GO."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import time
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import contract as c
from durable import identity,verify_seal,write_json,write_new

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler-root",required=True,type=Path)
    p.add_argument("--support-root",required=True,type=Path)
    p.add_argument("--out",required=True,type=Path)
    args=p.parse_args()
    seal=verify_seal(HERE)
    compiler=args.compiler_root.resolve(strict=True);support=args.support_root.resolve(strict=True)
    protocol=json.loads((HERE/"PROTOCOL_FROZEN.json").read_bytes())
    for name,pin in protocol["support_files"].items():
        path=support/name
        if path.is_symlink() or identity(path.read_bytes())!=pin:
            raise ValueError("fixed support source differs: "+name)
    def git(*a):
        return subprocess.check_output(["git",*a],cwd=compiler,timeout=10).decode().strip()
    if git("rev-parse","HEAD")!=c.COMPILER_COMMIT:
        raise ValueError("fixed Hepta compiler commit")
    if git("status","--porcelain","--untracked-files=all","--","hepta","tools","docs","pyproject.toml"):
        raise ValueError("compiler source namespace not clean")
    if git("rev-parse","HEAD^{tree}")!=protocol["compiler"]["tree"]:
        raise ValueError("fixed compiler tree differs")
    bp=protocol["compiler"]["authoring_file"]
    if identity((compiler/bp["path"]).read_bytes())!={"bytes":bp["bytes"],"sha256":bp["sha256"]}:
        raise ValueError("audited scalar authoring source differs")
    args.out.mkdir(parents=True,exist_ok=False)
    began=time.monotonic();attempted=returned=0
    write_json(args.out/"STARTED.json",{"seal":seal,"compiler_commit":c.COMPILER_COMMIT,
        "compiler_tree":git("rev-parse","HEAD^{tree}"),"build_attempts":0,"native_calls":0})
    try:
        sys.path.insert(0,str(support))
        from author_support import compile_new,tools
        author=tools(compiler)
        raw,names,proof=compile_new(author,(support/"upstream/finite_binary64.hepta").read_bytes(),
            {"load":"f1","load_work":"f2","put":"f3"},(HERE/"difference_plan.pseudo").read_text(),
            c.HIA_CONSTANTS,"wsp_hia_q32_difference_v1")
        original=author[3](raw).as_dict()
        document=copy.deepcopy(original)
        rename={fn["name"]:"wspdcq32_"+fn["name"] for fn in document["functions"]}
        for fn in document["functions"]:
            fn["name"]=rename[fn["name"]]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"]=="call":op["attrs"]["function"]=rename[op["attrs"]["function"]]
        emitted=author[4](document).encode()
        if author[3](emitted).as_dict()!=document:raise ValueError("Core exact roundtrip")
        inverse={v:k for k,v in rename.items()};restored=copy.deepcopy(document)
        for fn in restored["functions"]:
            fn["name"]=inverse[fn["name"]]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
        if restored!=original:raise ValueError("namespace inverse changed Core instructions")
        entry=rename[names["entry"]]
        if entry!="wspdcq32_f15":raise ValueError("entry numbering changed")
        write_new(args.out/"difference_plan.hepta",emitted)
        from hepta.hia_program_native import build_program_machine
        if time.monotonic()-began>120:raise TimeoutError("pre-emission deadline")
        write_json(args.out/"EMISSION_INTENT.json",{"shared_build_attempts_upper_bound":1,
            "entry":entry,"native_calls":0,"no_retry":True})
        attempted=1
        built=build_program_machine(author[3](emitted),args.out/"difference_plan.so",kind="shared",
            foreign_buffer_exports=((entry,c.FOREIGN_MAX_EXTENT),))
        returned=1
        image=(args.out/"difference_plan.so").read_bytes()
        if (not built["claims"]["direct_machine_code"] or built["claims"]["fallback_used"]
            or built["artifact_sha256"]!=identity(image)["sha256"]
            or [list(v) for v in built["foreign_buffer_exports"]]!=[[entry,c.FOREIGN_MAX_EXTENT]]
            or len(image)>4*1024*1024 or time.monotonic()-began>120):
            raise ValueError("direct image/ABI/acceptance bounds")
        result={"schema":"wsp-hia-q32-difference-build-v1","status":"BUILT_NOT_QUALIFIED",
            "source_seal":seal,"compiler_commit":c.COMPILER_COMMIT,"entry":entry,
            "image":identity(image),"core":identity(emitted),"build":built,
            "authoring_proof":proof,"namespace_inverse_exact":True,
            "shared_build_attempts":attempted,"shared_build_returns":returned,
            "native_calls":0,"old_kernel_calls":0,"model_calls":0,
            "acceptance_wall_seconds":time.monotonic()-began}
        rp=write_json(args.out/"BUILD.json",result)
        write_json(args.out/"BUILD_BINDING.json",{"schema":"wsp-hia-q32-difference-build-binding-v1",
            "source_seal":seal,"compiler_commit":c.COMPILER_COMMIT,"entry":entry,
            "image":identity(image),"core":identity(emitted),"build_result":rp,
            "native_qualification_started":False})
        print(json.dumps({"status":result["status"],"entry":entry,"image":result["image"]},sort_keys=True))
    except BaseException as error:
        write_json(args.out/"FAILURE.json",{"error_type":type(error).__name__,"error":str(error)[:4096],
            "shared_build_attempts":attempted,"shared_build_returns":returned,"native_calls":0})
        raise

if __name__=="__main__":
    main()
