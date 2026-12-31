# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import hashlib, json, re, resource, runpy, sys, os, subprocess, gzip, struct
from pathlib import Path
if not __debug__:
    raise SystemExit("need assertions")
os.umask(0o077)
assert sys.platform=="darwin" and os.uname().machine=="arm64"

def digest(body):
    return hashlib.sha256(body).hexdigest()

def exact(name,expected):
    body=Path(name).read_bytes()
    assert digest(body)==expected, name
    return body

def inputs():
    exact("compile.py","efbf49eae7979ddb00df17a72fee970dcf021093fbabe62de83c8797e42921b5")
    suite=json.loads(exact("inputs.json","602e472f58da93f5f8c55162ca32e6fd6c285ece6bb37a5f4480b1ad5c76ed0e"))
    return runpy.run_path("compile.py"),suite

def change(body,a,b):
    assert body.count(a)==1, a
    return body.replace(a,b)

def harness(source):
    for a,b in [
        ('#include "all.inc"','#include "all.inc"\n#include "repeat.inc"'),
        ("trial(int method,bool timed)","trial(int method,bool timed,u count=1)"),
        ("fn(p[0],p[1],p[2],p[3],p[4],p[5],out,n);",
         "const auto completed=invokeBlock(fn,p,out,n,count);"),
        ("if (timed && elapsed<=0)",'if (completed!=count) fail("count",method);\n    if (timed && elapsed<=0)'),
        ("for (int r=0;r<5;r++) for (int p=0;p<5;p++) {",
         "for (int r=0;r<5;r++) for (int pass=0;pass<2;pass++) for (int p=0;p<5;p++) {"),
        ("const auto elapsed=item.trial(k,true);",
         "const u count=((job+group+1+r+pass)&1)?64:1;\n    const auto elapsed=item.trial(k,true,count);"),
        ("%u,%u,%lld", "%u,%u,%u,%lld"), ("item.n,elapsed", "item.n,count,elapsed"),
        ("taken,ops,ns","taken,ops,count,ns"), ("  boundaries();","  testCount();\n  boundaries();")
    ]:
        source=change(source,a,b)
    return source

def build():
    tool,case=inputs()
    body=exact(Path(__file__).with_name("repeat.inc"),"9589ad5e865676c0636b8b8f587966fa0574cfac9f5e30bc5092010ceddaf341")
    if not Path("repeat.inc").exists():
        Path("repeat.inc").write_bytes(body)
    else:
        exact("repeat.inc",digest(body))
    for args in (["/usr/bin/uname","-smr"],["/usr/sbin/sysctl","-n","machdep.cpu.brand_string"],
                 ["/usr/bin/clang++","--version"],["/opt/homebrew/opt/rustup/bin/rustc","-vV"]):
        print(tool["run"](*args)[0].decode().strip())
    case["files"]["bench.cpp"]=harness(case["files"]["bench.cpp"])
    tool["save"](**case)
    tool["compile_suite"](case["payload"])
    tool["branchless"]()
    proof=tool["verify"](case["payload"])
    print("digest",proof)
    print("block",Path("variant.asm").read_text().split("\n_invokeBlock:\n",1)[1].split("\n_",1)[0][:1800])
    print("files",sorted(p.name for p in Path(".").iterdir()))
    for name in ("bench.cpp","variant-check.json","variant.asm","variant","variant.nm"):
        print(name,digest(Path(name).read_bytes()))

def capture():
    tool,case=inputs()
    exact("bench.cpp","e746763c2948e21eaf831264802a2121f9f6a2fd5bf35325dfc27b996a8353b4")
    exact("repeat.inc","9589ad5e865676c0636b8b8f587966fa0574cfac9f5e30bc5092010ceddaf341")
    program=Path("variant").resolve(strict=True)
    for args,key in [(["/usr/bin/otool","-tvV","variant"],"variant.asm"),
                     (["/usr/bin/nm","-n","variant"],"variant.nm")]:
        assert tool["run"](*args)[0]==Path(key).read_bytes()
    proof=tool["verify"](case["payload"])
    body=Path("variant.asm").read_text().split("\n_invokeBlock:\n",1)[1].split("\n_",1)[0]
    lines=[line.split() for line in body.strip().splitlines()]
    (i,)=[i for i,line in enumerate(lines) if line[1]=="blr"]
    assert [l[1] for l in lines[i+1:i+4]]==["add","subs","b.ne"]
    assert int(lines[i+3][2],16)<=int(lines[i][0],16)
    assert lines[i+2][2]==lines[i+2][3] and lines[i+2][4] in ("#0x1","#1")
    print("verified",proof,"block",digest(body.encode()),flush=True)
    def limit():
        for item,value in ((resource.RLIMIT_CPU,240),(resource.RLIMIT_FSIZE,0),(resource.RLIMIT_CORE,0)):
            resource.setrlimit(item,(value,value))
    exact(program,proof)
    result=subprocess.run([str(program)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=270,preexec_fn=limit)
    exact(program,proof)
    assert result.args==[str(program)]
    print("result",result.returncode,result.stderr.decode()[:500],flush=True)
    rows=result.stdout.decode().splitlines()
    assert not result.returncode and len(rows)==63001
    assert result.stderr.endswith(b"boundary_cases=7020 boundary_calls=35100\n")
    payload=bytearray()
    header=rows[0].replace(",count,ns",",ns")
    split={1:[header],64:[header]}
    for row in rows[1:]:
        rest,count,elapsed=row.rsplit(",",2)
        split[int(count)].append(rest+","+elapsed)
        payload.extend(struct.pack("<I",int(elapsed)))
    assert len(split[1])==len(split[64])==31501
    def save(k,v):
        with open(k,"xb") as out:
            out.write(v)
        print(k,len(v),digest(v),flush=True)
    save("blocks.csv",result.stdout)
    save("blocks.log",result.stderr)
    save("blocks.times",payload)
    for n,group in split.items():
        save("calls"+str(n)+".csv",("\n".join(group)+"\n").encode())
    compact=gzip.compress(payload,9,mtime=0)
    assert gzip.decompress(compact)==payload
    save("blocks.gz",compact)

if __name__=="__main__":
    build()
    capture()
