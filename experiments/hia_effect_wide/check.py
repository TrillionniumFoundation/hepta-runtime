# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""The independent GNU oracle is assembled only for byte comparison. Never run it."""
import json
from pathlib import Path
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0,str(Path(__file__).resolve().parent))
from author import constants,SOURCE,PATH
from shared import HERE,OBJECTS,TOOLS,require,pin,digest,expected,dump,cases


def model(source,data,cap):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import reference_observation
    core = assemble_program(source)
    parts = [data,b"?"*cap,b"x"*8]
    req = dict(function="f0",arguments=[dict(bytes_hex=x.hex()) for x in parts])
    got = reference_observation(core,req,(("f0",1048576),),steps=10_000_000,heap=0)
    require(got["status"]=="returned","vm")
    return got


def verify_vm(item):
    source,name,data,cap = item
    got = model(source,data,cap)
    value,response = expected(data,cap)
    require(got["values"]==[value] and [b["sha256"] for b in got["buffers"]]==
            [digest(x) for x in (data,response+b"?"*(cap-len(response)),b"x"*8)],name)
    return dict(case=name,steps=got["ledger"]["steps"])


def compile_source(tool,source):
    return subprocess.check_output([tool],input=source,timeout=10)


def check_source(work,src):
    from obligations import audit
    records = {}
    _,sample = expected(b"",79)
    for kind,toolsha in TOOLS.items():
        tool = work/kind
        pin(tool,toolsha)
        data = compile_source(tool,src)
        elf = compile_source(tool,src.replace(b"runtime_process_list_page_wire_v1",b"selfhost_elf",1))
        require(digest(elf)==OBJECTS[kind],"ELF identity")
        out = work/(kind+".o")
        out.write_bytes(elf)
        (work/(kind+".flat")).write_bytes(data)
        oracle = work/(kind+".ref.o")
        options = ["-DVECTOR"] if kind=="wide" else []
        subprocess.run(["gcc",*options,"-c",HERE/"oracle.S","-o",oracle],check=True)
        for obj in (out,oracle):
            file = obj.with_suffix(".text")
            subprocess.run(["objcopy","--only-section=.text","-O","binary",obj,file],check=True)
            require(file.read_bytes()==data,"whole .text agreement")
        require(data[-79:]==sample,"prefix and suffix")
        records[kind] = dict(elf=digest(elf),text=digest(data),tool=toolsha,
                             instructions_bytes=len(data)-135,literal_bytes=135,local=audit(data))
    return records


def acceptance(work,src):
    fields,stores = constants(src)
    require(len(fields)==30,"payload shape")
    a,b = fields[0]
    invalid = [src[:-1],src+b"\n",src.replace(b"65536",b"65535",1),
               src.replace(b"buffer.store(",b"buffer.load(",1),
               src.replace(b"compare.gt",b"compare.ge",1),
               src.replace(b"ret(v16)",b"ret(v17)",1)]
    invalid += [src[:a]+x+src[b:] for x in (b"256",b"99999",b"01",b"x",b"-1",b"")]
    for kind in TOOLS:
        for item in invalid:
            p = subprocess.run([work/kind],input=item,capture_output=True,timeout=4)
            require(p.returncode==2 and not p.stdout,"reject unrelated source")
    variants = []
    for seed in (0,1,71,255):
        token = [(seed+i*29)&255 for i in range(len(fields))]
        alt = src
        for (start,stop),v in reversed(list(zip(fields,token))):
            alt = alt[:start]+str(v).encode()+alt[stop:]
        payload = bytes(token[i] if i>=0 else -1-i for i in stores)
        test = model(alt,b"",79)
        require(test["values"]==[79] and test["buffers"][1]["sha256"]==digest(payload),
                "alternate template VM")
        for kind in TOOLS:
            image = compile_source(work/kind,alt)
            fixed = (work/(kind+".flat")).read_bytes()
            require(image==fixed[:-79]+payload,"variable payload only")
        variants.append(digest(alt))
    return dict(source_variants=variants,refusals_each=len(invalid),independent_literals=len(fields))


def main():
    hepta,runtime,work = (Path(s).resolve(strict=True) for s in sys.argv[1:])
    sys.path.insert(0,str(hepta))
    src = pin(runtime/PATH,SOURCE)
    report = dict(source=PATH,source_sha256=SOURCE,plans=check_source(work,src),
                  recognition=acceptance(work,src))
    print("GNU, HIA flat/ELF, literals and arithmetic agree",flush=True)
    samples = [(src,name,data,cap) for name,data,cap in cases()
               if not name.startswith(("clean","short","tail","lane","onehot"))
               or name in ("clean0","clean64","clean65","clean128","tail127","short65","lane0",
                          "lane23","onehot8","onehot63")]
    with ProcessPoolExecutor(max_workers=2) as pool:
        report["vm"] = list(pool.map(verify_vm,samples))
    dump(work/"checked.json",report)
    print(len(report["vm"]),"original Core VM checks")


if __name__=="__main__":
    main()
