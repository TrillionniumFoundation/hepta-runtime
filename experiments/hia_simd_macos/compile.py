# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import os, subprocess, hashlib, json, sys, re, struct
if not __debug__:
    raise SystemExit('verification needs Python assertions')
from pathlib import Path
os.umask(0o077)
os.environ["TMPDIR"]=os.getcwd()
os.environ["CLANG_MODULE_CACHE_PATH"]=os.path.join(os.getcwd(),"modules")
def sha(b):
    return hashlib.sha256(b).hexdigest()
def run(*args,timeout=40):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode:
        sys.stderr.write(p.stderr.decode('utf8','replace')[:4000])
        raise SystemExit("failed "+str(args[0])+" "+str(p.returncode))
    return p.stdout,p.stderr
def save(files,payload):
    for name,body in files.items():
        with open(name,"xb") as f: f.write(body.encode())
    for name,obj in payload.items():
        data=bytes.fromhex(obj["hex"])
        assert sha(data)==obj["sha256"]
        assert data[320:320+4*len(obj["words"])]==struct.pack("<"+"I"*len(obj["words"]),*obj["words"])
        with open(name+".o","xb") as f: f.write(data)
def compile_suite(payload):
    cpp=["/usr/bin/clang++","-O3","-mcpu=native","-std=c++17","-fno-lto"]
    out,err=run(*cpp,"-Rpass=loop-vectorize","-Rpass-missed=loop-vectorize","-c","loops.cpp","-o","cpp.o")
    Path("vector.cpp.log").write_bytes(err)
    out,err=run("/opt/homebrew/opt/rustup/bin/rustc","--edition","2021","--crate-type","lib","-C","opt-level=3","-C","target-cpu=native","-C","panic=abort","-C","codegen-units=1","-C","debug-assertions=no","--emit=obj","loops.rs","-o","rust.o")
    run(*cpp,"bench.cpp",*(name+".o" for name in payload),"cpp.o","rust.o","-o","timing")
    nm=run("/usr/bin/nm","-n","timing")[0].decode()
    asm=run("/usr/bin/otool","-tvV","timing")[0].decode()
    Path("nm.txt").write_text(nm)
    Path("disasm.txt").write_text(asm)
    print("compile",sha(Path('timing').read_bytes()))
    print("vectors",Path("vector.cpp.log").read_text()[:1300])
    print("\n".join(x for x in nm.splitlines() if "_batch_" in x))
    initial=asm.split("\n_rust_batch_exchange:\n",1)[1].split("\n_",1)[0]
    print("conditional exchange vectorized",bool(re.search(r"\.(4s|16b|2s|2d|8b|8h)\s",initial)))
def branchless():
    original=Path("loops.rs").read_text()
    assert sha(original.encode())=="11439a9d64ab8b70db89b99efc84aff2a9b94c41016b9bc63cca5de04867970c"
    word='if n & 1 != 0 { b } else { a }'
    assert original.count(word)==1
    alt=original.replace(word,'a.wrapping_add(b.wrapping_sub(a).wrapping_mul(n & 1))')
    assert sha(alt.encode())=="9759b20016643b800c4ef71f0a6c476a5e8d9705d3ebebce6ccfe6230472da9d"
    Path("vector.rs").write_text(alt)
    run("/opt/homebrew/opt/rustup/bin/rustc","--edition","2021","--crate-type","lib","-C","opt-level=3","-C","target-cpu=native","-C","panic=abort","-C","codegen-units=1","-C","debug-assertions=no","--emit=obj","vector.rs","-o","alternative.o")
    payload=sorted(x.name for x in Path(".").glob("*_batch_*.o"))
    assert len(payload)==15
    run("/usr/bin/clang++","-O3","-mcpu=native","-std=c++17","-fno-lto","bench.cpp",*payload,"cpp.o","alternative.o","-o","variant")
    nm=run("/usr/bin/nm","-n","variant")[0].decode()
    asm=run("/usr/bin/otool","-tvV","variant")[0].decode()
    Path("variant.nm").write_text(nm)
    Path("variant.asm").write_text(asm)
    print("variant",sha(Path("variant").read_bytes()),"source",sha(alt.encode()))
    part=asm.split("\n_rust_batch_exchange:\n",1)[1].split("\n_",1)[0]
    print("exchange",part[0:350],"\n", "\n".join(x for x in part.splitlines() if "4s" in x)[:620])

def verify(payload):
    executable=Path("variant").read_bytes()
    assert struct.unpack_from("<II",executable)==(0xfeedfacf,0x100000c)
    p=32
    text=None
    for _ in range(struct.unpack_from("<I",executable,16)[0]):
        cmd,size=struct.unpack_from("<II",executable,p)
        if cmd==25 and executable[p+8:p+24].rstrip(b'\0')==b"__TEXT":
            vm,mem,start,length=struct.unpack_from("<QQQQ",executable,p+24)
            assert start+length<=len(executable)
            text=(vm,start,length)
        p+=size
    assert text
    vm,start,length=text
    nm=Path("variant.nm").read_text()
    asm=Path("variant.asm").read_text()
    symbols={n:int(address,16) for address,n in re.findall(r"(?m)^([0-9a-f]+) T _(\w+_batch_\w+)$",nm)}
    assert len(symbols)==25 and set(payload)<=set(symbols)
    for name,record in payload.items():
        raw=struct.pack("<"+"I"*len(record["words"]),*record["words"])
        begin=start+symbols[name]-vm
        assert start<=begin and begin+len(raw)<=start+length
        assert executable[begin:begin+len(raw)]==raw, name
    checks={}
    for name in symbols:
        fragment=asm.split("\n_"+name+":\n",1)[1].split("\n_",1)[0]
        instructions=re.findall(r"(?m)^[\da-f]+\s+(\S+)",fragment)
        first_ret=instructions.index("ret")
        assert first_ret>0
        assert not any(op in ("bl","blr") for op in instructions[:first_ret])
        vec=[op for op in instructions if re.search(r"\.(4s|16b|2s|2d|8b|8h)$",op)]
        assert vec, name
        checks[name]=len(vec)
    Path("variant-check.json").write_text(json.dumps(checks,sort_keys=True))
    return sha(executable)
def time_once(label,digest):
    import resource
    def limit():
        resource.setrlimit(resource.RLIMIT_CPU,(90,90))
        resource.setrlimit(resource.RLIMIT_FSIZE,(0,0))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    executable=Path("variant").resolve(strict=True)
    assert sha(executable.read_bytes())==digest
    result=subprocess.run([str(executable)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=100,preexec_fn=limit)
    assert result.args==[str(executable)] and sha(executable.read_bytes())==digest
    print("variant",result.returncode,result.stderr.decode()[:500],flush=True)
    assert not result.returncode and len(result.stdout.splitlines())==31501
    with open(label+".csv","xb") as f:f.write(result.stdout)
    with open(label+".log","xb") as f:f.write(result.stderr)
    print("record",label,len(result.stdout),sha(result.stdout),flush=True)

def main():
    assert sys.platform=="darwin" and os.uname().machine=="arm64"
    assert sha(Path("inputs.json").read_bytes())=="602e472f58da93f5f8c55162ca32e6fd6c285ece6bb37a5f4480b1ad5c76ed0e"
    print(run("/usr/bin/uname","-smr")[0].decode())
    print(run("/usr/sbin/sysctl","-n","machdep.cpu.brand_string")[0].decode())
    print(run("/usr/bin/clang++","--version")[0].decode())
    print(run("/opt/homebrew/opt/rustup/bin/rustc","-vV")[0].decode())
    print(sys.version)
    data=json.loads(Path("inputs.json").read_bytes())
    save(**data)
    compile_suite(data["payload"])
    branchless()
    proof=verify(data["payload"])
    print("linked",proof,flush=True)
    for name in ("first","second","third"):
        time_once(name,proof)

if __name__=="__main__":
    main()
