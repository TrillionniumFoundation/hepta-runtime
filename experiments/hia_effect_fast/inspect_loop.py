# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile and check the real source, typed alternatives, and fallback paths."""
from pathlib import Path
import json
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from pins import TOOLS,ELFS,SAMPLE,MODES,pinned,digest,require
from check_loop import induction,decode


def launch(path,data):
    r = subprocess.run([path],input=data,capture_output=True,timeout=10,env={"PATH":"","LC_ALL":"C"})
    return r.returncode,r.stdout,r.stderr


def emit(path,source):
    code,raw,errors = launch(path,source)
    require(code==0 and raw and not errors,"ordinary compiler rejection")
    return raw


def verify_flat(source,tool):
    from tools.qualify_hia_selfhost import inspect_selfhost_object
    from tools.hia_selfhost_names import profile_source
    flat = emit(tool,source)
    obj = emit(tool,profile_source(source,"selfhost_elf"))
    meta = inspect_selfhost_object(obj)
    require(meta["exports"]==["f0"] and meta["text_sha256"]==digest(flat)
            and meta["text_bytes"]==len(flat) and obj[64:64+len(flat)]==flat,"ELF/flat mismatch")
    return flat,obj


def main():
    hepta,previous,folder = (Path(x).resolve(strict=True) for x in sys.argv[1:])
    sys.path[:0] = [str(hepta),str(previous)]
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from hepta.hia_program import verify_program
    from hepta.hia_agent_buffers import reference_observation
    from hepta.hia_call_expansion import propose_leaf_call_expansion,verify_leaf_call_expansion
    from plans import project
    src = pinned(hepta/"examples/hia_bootstrap/bytesum.hepta",SAMPLE)
    induction()
    for key,pin in TOOLS.items():
        pinned(folder/key,pin)
    core = assemble_program(src)
    p = propose_leaf_call_expansion(core,callees=["f1"])
    require(verify_leaf_call_expansion(core,p)["status"]=="verified","inline checker")
    inline = render_assembly(project(verify_program(p["candidate_core"]),["f1"])).encode()
    documents = {}
    images = {}
    for name in ELFS:
        source = inline if name=="inline" else src
        tool = folder/("stock" if name=="inline" else name)
        flat,obj = verify_flat(source,tool)
        require(digest(obj)==ELFS[name],"image identity")
        images[name] = dict(text_sha256=digest(flat),text_bytes=len(flat),object_sha256=digest(obj))
        if name in MODES:
            images[name].update(decode(flat,name,5381,33))
        (folder/(name+".o")).write_bytes(obj)
    # Vary both parameters. Test through the immutable typed VM, inspect
    # generated objects, but execute only the reviewed primary native cohort.
    controls = [(0,0),(1,1),(5,3),(23,7),(0xffffffff,9),(0x80000000,65),
                (17,0x80000001),(0x7fffffff,0xffffffff)]
    for seed,factor in controls:
        source = src.replace(b"5381",str(seed).encode()).replace(b'":33}',b'":'+str(factor).encode()+b'}')
        trial = assemble_program(source)
        inp = bytes(range(17))
        h = seed
        for b in inp:
            h = ((h*factor)^b)&0xffffffff
        call = {"function":"f0","arguments":[{"bytes_hex":x.hex()} for x in (inp,b"X",b"Y")]}
        vm = reference_observation(trial,call,(("f0",1048576),),steps=2000000,heap=0)
        require(vm["values"]==[h] and [b["sha256"] for b in vm["buffers"]][1:]==
                [digest(bytes([h&255]))]*2,"VM semantics")
        row = {}
        for mode in MODES:
            flat,_ = verify_flat(source,folder/mode)
            row[mode] = decode(flat,mode,seed,factor)
        documents[trial.sha256] = dict(seed=seed,factor=factor,rows=row)
    # Verify publication gating with an incorrect claim, not an altered executable.
    for mode in MODES:
        try:
            decode(emit(folder/mode,src),mode,5382,33)
        except ValueError:
            pass
        else:
            raise ValueError("wrong seed was accepted")
    variants = {
        "inline":inline,
        "alternate_op":src.replace(b"bit.xor",b"int.add.wrap"),
        "alternate_store":src.replace(b"buffer.store(v24",b"buffer.store(v23"),
        "different_index":src.replace(b'v21:usize = const() {"value":1}',b'v21:usize = const() {"value":2}'),
        "rename":src.replace(b"v27",b"octet"),
        "crlf":src.replace(b"\n",b"\r\n"),
        "no_final_lf":src.rstrip(b"\n"),
        "overflow":src.replace(b"5381",b"4294967296"),
        "unknown_op":src.replace(b"bit.xor",b"bad.op"),
        "missing_end":src[:-4],
        "effect":src.replace(b"read,write,trap",b"read,trap"),
        "empty":b"",
    }
    unchanged = {}
    for key,data in variants.items():
        baseline = launch(folder/"stock",data)
        require(baseline[0] in (0,2),"unexpected stock result")
        for mode in MODES:
            require(launch(folder/mode,data)==baseline,"diagnostic or fallback drift "+key)
        unchanged[key] = baseline[0]
    report = dict(source_sha256=SAMPLE,core_sha256=core.sha256,images=images,parameter_cases=documents,
                  unchanged=unchanged,wrong_seed_rejections=len(MODES),compilers=TOOLS)
    (folder/"verification.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print({k:image["text_bytes"] for k,image in images.items()},unchanged)


if __name__=="__main__":
    main()
