#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the HIA shared statx owner with complete fixed Rust metadata code."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading
import tomllib

PREFIX="authoring/public_process_v1/"
RUST_SOURCE_SHA="77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d"
RUST_COMMIT="59807616e1fa2540724bfbac14d7976d7e4a3860"
PENDING=0xfffffffd
SHORT=0xfffffffe
INVALID=0xffffffff
MASK=(1<<64)-1
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def extract(source,start):
    assert source.count(start)==1,start
    at=source.index(start);opened=source.index("{",at);depth=1;i=opened+1
    while depth:
        if source[i]=="{":depth+=1
        elif source[i]=="}":depth-=1
        i+=1
    return source[at:i]
def oracle_build(runtime,rust_source,output):
    original=rust_source.read_bytes();assert pin(original)["sha256"]==RUST_SOURCE_SHA
    text=original.decode();template_path=Path(__file__).with_name("statx_test_oracle.rs.in")
    template=template_path.read_bytes();begin=text.index("    #[derive(Clone)]\n    pub struct FileAttr {")
    end=text.index("    // We prefer `statx` on Linux",begin)
    first_impl=text.index("    impl FileAttr {")
    pieces={"FILE_ATTR":text[begin:end],"TRY_STATX":extract(text,"    unsafe fn try_statx("),
        "FROM_STAT64":extract(text[first_impl:text.index("} else {",first_impl)],"        fn from_stat64(stat: stat64) -> Self {"),
        "FILE_METADATA":extract(text,"    pub fn file_attr(&self) -> io::Result<FileAttr> {"),
        "PATH_STAT":extract(text,"pub fn stat(p: &CStr) -> io::Result<FileAttr> {"),
        "PATH_LSTAT":extract(text,"pub fn lstat(p: &CStr) -> io::Result<FileAttr> {")}
    # Two platform branches define from_stat64. Select its whole GNU body by
    # its actual first brace range, without editing any body or condition.
    package=output/"oracle";(package/"src").mkdir(parents=True)
    rendered=template.decode()
    for name,piece in pieces.items():
        assert rendered.count("@@"+name+"@@")==1;rendered=rendered.replace("@@"+name+"@@",piece)
        (output/("original-"+name+".rs")).write_text(piece)
    (package/"src/main.rs").write_text(rendered)
    original_lock=(runtime/"Cargo.lock").read_bytes();packages=tomllib.loads(original_lock.decode())["package"]
    pinned={(p["name"],p["version"],p.get("checksum")) for p in packages}
    manifest='[package]\nname="original-linux-statx-metadata"\nversion="0.0.0"\nedition="2024"\n[dependencies]\n'
    for name in ("libc","serde_json"):
        versions=[p["version"] for p in packages if p["name"]==name];assert len(versions)==1
        features=',features=["float_roundtrip","raw_value"]' if name=="serde_json" else ""
        manifest+=f'{name}={{version="={versions[0]}"{features}}}\n'
    (package/"Cargo.toml").write_text(manifest);(package/"Cargo.lock").write_bytes(original_lock)
    rustc=subprocess.check_output(["rustc","+1.95.0","-vV"]);assert RUST_COMMIT.encode() in rustc
    with (output/"oracle-build.log").open("xb") as log:
        subprocess.run(["cargo","+1.95.0","metadata","--offline","--format-version","1"],cwd=package,
            check=True,stdout=subprocess.DEVNULL,stderr=log)
        current=tomllib.loads((package/"Cargo.lock").read_text())["package"]
        assert all((x["name"],x["version"],x.get("checksum")) in pinned for x in current if "source" in x)
        built=subprocess.run(["cargo","+1.95.0","build","--locked","--offline","--message-format=json"],
            cwd=package,check=True,stdout=subprocess.PIPE,stderr=log)
    (output/"cargo-artifacts.jsonl").write_bytes(built.stdout)
    binaries=[Path(row["executable"]) for row in map(json.loads,built.stdout.splitlines())
        if row.get("reason")=="compiler-artifact" and row.get("executable")]
    assert len(binaries)==1
    proof={"full_source":pin(original),"reference_functions":{name:pin(value.encode()) for name,value in pieces.items()},
        "reference_function_bodies_unchanged":True,"fixture":pin(template),"rendered":pin(rendered.encode()),
        "rustc_verbose":rustc.decode(),"lock":pin((package/"Cargo.lock").read_bytes()),"binary":pin(binaries[0].read_bytes())}
    (output/"ORACLE.json").write_bytes(encoded(proof));return binaries[0],proof

STAT_FIELDS=(("dev",0,"Q"),("ino",8,"Q"),("nlink",16,"Q"),("mode",24,"I"),
    ("uid",28,"I"),("gid",32,"I"),("rdev",40,"Q"),("size",48,"q"),("blksize",56,"q"),
    ("blocks",64,"q"),("atime",72,"q"),("atime_ns",80,"q"),("mtime",88,"q"),
    ("mtime_ns",96,"q"),("ctime",104,"q"),("ctime_ns",112,"q"))
def normalized(raw):
    assert len(raw)==224 and raw[:8]==b"PJRSMR01" and raw[200:]==b"\0"*24
    kind,err,extra=struct.unpack_from("<3Q",raw,8)
    if kind:
        assert extra==0 and raw[32:]==b"\0"*192
        return {"kind":"nul"} if kind==2 else {"kind":"error","errno":err}
    assert err==0 and extra in (0,1)
    fields={name:struct.unpack_from("<"+fmt,raw,32+at)[0] for name,at,fmt in STAT_FIELDS}
    additional=None
    if extra:
        mask,sec,nano=struct.unpack_from("<QqQ",raw,176);additional={"mask":mask,"btime":sec,"btime_ns":nano}
    else:assert raw[176:]==b"\0"*48
    return {"kind":"ok","fields":fields,"extra":additional}
def samples():
    rows=[]
    for number in range(4):
        x=bytearray(256);s=bytearray(144)
        values=[0,1,0xffffffff,0x80000000]
        for offset in (0,4,16,20,24,128,132,136,140):struct.pack_into("<I",x,offset,values[(number+offset//4)%4])
        struct.pack_into("<H",x,28,(0,0o100600,0xffff,0x8000)[number])
        for offset in (32,40,48):struct.pack_into("<Q",x,offset,(0,1,MASK,1<<63)[number])
        for offset in (64,80,96,112):
            struct.pack_into("<qI",x,offset,(0,-1,-(1<<63),(1<<63)-1)[number],values[number])
        for name,offset,fmt in STAT_FIELDS:
            value=(0,1,(1<<(struct.calcsize(fmt)*8))-1,1<<(struct.calcsize(fmt)*8-1))[number]
            if fmt=="q" and value>=1<<63:value-=1<<64
            struct.pack_into("<"+fmt,s,offset,value)
        rows.append((bytes(x),bytes(s)))
    return rows
def case(sample=1,**changes):
    x,s=samples()[sample]
    value={"initial":0,"scenario":"serial","complete":True,"mode":1,"fd":-100,
        "path":b"/fixture".hex(),"error":0,"probe":14,"fallback_error":0,"statx":x.hex(),"stat":s.hex()}
    value.update(changes);return value

class Native:
    def __init__(self,common,library,image,observed=False):
        self.common=ctypes.CDLL(str(common));self.lib=ctypes.CDLL(str(library));self.image=image
        p=ctypes.c_void_p;q=ctypes.c_uint64
        def bind(owner,name,args,result):
            fn=getattr(owner,name);fn.argtypes=args;fn.restype=result;return fn
        self.global_cell=bind(self.common,"hia_runtime_statx_global",[],p);self.cell=self.global_cell()
        self.load=bind(self.common,"hia_runtime_statx_load",[p,ctypes.POINTER(q)],ctypes.c_int)
        self.store=bind(self.common,"hia_runtime_statx_store",[p,q],ctypes.c_int)
        self.invoke=bind(self.lib,"runtime_statx_metadata",[p,p,q,ctypes.c_int,p,q,p,q],ctypes.c_uint32)
        if observed:self.reset=bind(self.common,"hia_runtime_statx_set_observed",[ctypes.c_uint],ctypes.c_int)
    def state(self):
        value=ctypes.c_uint64(99);assert self.load(self.cell,ctypes.byref(value))==0;return value.value
    def call(self,mode,fd,path):
        before=set(os.listdir('/proc/self/fd'));out=ctypes.create_string_buffer(b"\xa5"*224)
        source=ctypes.create_string_buffer(path,len(path)+1)
        code=self.invoke(self.image._address,self.cell,mode,fd,source,len(path),out,224)
        assert code==224 and source.raw[:len(path)]==path and set(os.listdir('/proc/self/fd'))==before
        return normalized(out.raw[:224])

def build_observed(runtime,output):
    area=output/"test-carrier";area.mkdir()
    common=area/"libhia-statx-test.so";library=area/"statx-test.so"
    common_command=["cc","-shared","-fPIC","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-DHIA_OBSERVATION_AUDIT_OBSERVED","-Wl,-z,noexecstack,-Bsymbolic,--no-undefined,-soname,libhia-statx-test.so",
        "-o",str(common),str(runtime/(PREFIX+"statx_availability_carrier.c"))]
    command=["cc","-shared","-fPIC","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-Wl,-z,noexecstack,-Bsymbolic,--no-undefined","-o",str(library),
        str(runtime/(PREFIX+"statx_metadata_carrier.c")),"-L"+str(area),"-Wl,-rpath,$ORIGIN","-lhia-statx-test"]
    with (area/"build.log").open("xb") as log:
        for argv in (common_command,command):subprocess.run(argv,check=True,stdout=log,stderr=subprocess.STDOUT)
    proof={"test_only_atomic_initializer":True,"metadata_carrier_source_unchanged":True,
        "availability_translation_units":1,"common":pin(common.read_bytes()),"library":pin(library.read_bytes()),
        "common_command":common_command,"command":command}
    (area/"CONSTRUCTION.json").write_bytes(encoded(proof));return common,library,proof

class Task:
    def __init__(self,module,native,config,identity=0):
        self.module=module;self.native=native;self.config=config;self.identity=identity;self.trace=[]
        path=bytes.fromhex(config["path"]);self.path=path;self.out=module.Guarded(224);self.work=module.Guarded(1025+len(path))
        ctypes.memset(self.out.address,0xa5,224);ctypes.memset(self.work.address,0,self.work.size)
        self.wire=b"PJRSMQ01"+module.words(1,config["mode"],config["fd"]&MASK,len(path),0,0,0)+path
        self.code=module.call(native.image,self.wire,self.out,self.work)
    def value(self,at):return self.module.word(self.work.read(),at)
    def record(self,row):self.trace.append({**row,"id":self.identity})
    def action(self):assert self.code==PENDING;return self.value(144)
    def deliver(self,error=0,raw=b"",value=None):
        assert self.code==PENDING and self.out.read()==b"\xa5"*224
        action=self.action()
        if value is None:value=(-error)&MASK
        if raw:ctypes.memmove(self.work.address+256,raw,len(raw))
        for at,x in ((192,1),(200,value),(208,error),(216,len(raw))):self.module.put(self.work.address,at,x)
        wire=self.wire[:8]+self.module.words(2)+self.wire[16:]
        self.code=self.module.call(self.native.image,wire,self.out,self.work)
        assert self.code in (PENDING,224)
    def effect(self):
        action=self.action();config=self.config
        if action==5:
            value=self.native.state();self.record({"op":"load","value":value});self.deliver(value=value)
        elif action==6:
            value=self.value(184);assert self.native.store(self.native.cell,value)==0
            self.record({"op":"store","value":value});self.deliver()
        elif action in (1,2):
            fd=self.value(152);fd=fd-(1<<64) if fd>>63 else fd
            self.record({"op":"statx","fd":fd,"flags":self.value(176),"mask":self.value(184),"probe":action==2})
            error=config["probe" if action==2 else "error"]
            self.deliver(error,b"" if error or action==2 else bytes.fromhex(config["statx"]))
        else:
            assert action in (3,4)
            if not config["complete"]:return {"kind":"fallback"}
            op="fstat" if action==3 else "lstat" if config["mode"]==2 else "stat"
            self.record({"op":op,"fd":config["fd"]});error=config["fallback_error"]
            self.deliver(error,b"" if error else bytes.fromhex(config["stat"]))
        return None
    def finish(self):
        while self.code==PENDING:
            result=self.effect()
            if result is not None:return result
        return normalized(self.out.read())
    def close(self):self.out.close();self.work.close()

def differential(module,native,oracle,output):
    rows=[];counter=0
    def expected(config,label,pass_fds=()):
        nonlocal counter
        run=subprocess.run([str(oracle)],input=encoded(config),stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            pass_fds=pass_fds,timeout=10)
        area=output/f"oracle-{counter:03d}-{label}";counter+=1
        area.with_suffix('.input.json').write_bytes(encoded(config));area.with_suffix('.stdout').write_bytes(run.stdout)
        area.with_suffix('.stderr').write_bytes(run.stderr);assert run.returncode==0,(label,run.stderr.decode())
        return json.loads(run.stdout)
    configs=[]
    for sample in range(4):
        for mode in range(3):
            configs.append(case(sample,mode=mode,fd=7 if mode==0 else -100,path="" if mode==0 else b"/fixture".hex()))
    for initial in range(3):
        for error,probe,fallback_error in ((13,14,0),(38,14,0),(5,1,0),(1,38,0),(4,12,9),(5,0,0)):
            for mode in (0,2):
                configs.append(case(initial=initial,error=error,probe=probe,fallback_error=fallback_error,
                    mode=mode,fd=7 if mode==0 else -100,path="" if mode==0 else b"/fixture".hex()))
    configs.append(case(path=b"/embedded\0nul".hex()))
    for i,config in enumerate(configs):
        reference=expected(config,f"serial-{i}");assert native.reset(config["initial"])==0
        task=Task(module,native,config)
        try:
            result=task.finish();assert [result]==reference["results"],(config,result,reference)
            assert task.trace==reference["trace"],(config,task.trace,reference["trace"])
            rows.append({"case":"serial-original-function","input":config,"output":result,"trace":task.trace})
        finally:task.close()
    # Explicitly interleave the two actual Relaxed loads around an intervening
    # owner. Each task has separate native workspace and shares one atomic cell.
    config=case(scenario="second-load-present",complete=False)
    reference=expected(config,"second-load-present");assert native.reset(0)==0
    first=Task(module,native,{**config,"error":13},1);second=None;third=None
    try:
        first.effect();assert first.action()==1
        second=Task(module,native,config,2);second_result=second.finish()
        first.effect();first_result=first.finish()
        third=Task(module,native,{**config,"error":5},3);third_result=third.finish()
        results=[first_result,second_result,third_result]
        assert results==reference["results"] and native.state()==1
        for task in (first,second,third):assert task.trace==[x for x in reference["trace"] if x["id"]==task.identity]
        rows.append({"case":"failed-statx-second-load-sees-other-owner-present","results":results,"reference":reference})
    finally:
        for task in (first,second,third):
            if task:task.close()
    config=case(scenario="present-success-after-unavailable",complete=False)
    reference=expected(config,"present-success-after-unavailable");assert native.reset(0)==0
    first=Task(module,native,{**config,"error":13,"probe":38},1);second=third=fourth=None
    try:
        for _ in range(3):first.effect()
        assert first.action()==2
        second=Task(module,native,config,2);second_result=second.finish()
        third=Task(module,native,config,3);third.effect();assert third.action()==1
        first.effect();first_result=first.finish();assert native.state()==2
        third_result=third.finish();assert native.state()==2
        fourth=Task(module,native,config,4);fourth_result=fourth.finish()
        results=[first_result,second_result,third_result,fourth_result];assert results==reference["results"]
        for task in (first,second,third,fourth):assert task.trace==[x for x in reference["trace"] if x["id"]==task.identity]
        rows.append({"case":"already-present-success-does-not-overwrite-concurrent-unavailable","results":results,"reference":reference})
    finally:
        for task in (first,second,third,fourth):
            if task:task.close()
    return rows,expected

def physical(native,expected,output,forced_fallback=False):
    area=output/("fallback-files" if forced_fallback else "production-files");area.mkdir();plain=area/"plain"
    plain.write_bytes(b"actual-metadata");(area/"dir").mkdir();(area/"link").symlink_to("plain");(area/"dangling").symlink_to("missing")
    invalid_utf8=os.fsencode(area)+b"/name-\xff";fd=os.open(invalid_utf8,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
    hard=area/"hard";os.link(plain,hard);rows=[]
    paths=[os.fsencode(p) for p in (plain,area/"dir",area/"link",area/"dangling",area/"missing")]+[invalid_utf8,b"",b"/NUL\0tail"]
    if forced_fallback:assert native.store(native.cell,2)==0
    for path in paths:
        for mode in (1,2):
            config=case(real=True,initial=2 if forced_fallback else 0,mode=mode,path=path.hex())
            reference=expected(config,"actual-path");result=native.call(mode,-100,path)
            assert [result]==reference["results"],(path,mode,result,reference)
            rows.append({"mode":mode,"path_hex":path.hex(),"result":result})
    descriptor=os.open(plain,os.O_RDONLY|os.O_CLOEXEC)
    try:
        for fd in (descriptor,-1):
            config=case(real=True,initial=2 if forced_fallback else 0,mode=0,fd=fd,path="")
            reference=expected(config,"actual-descriptor",(descriptor,));result=native.call(0,fd,b"")
            assert [result]==reference["results"],(fd,result,reference)
            rows.append({"mode":0,"fd":fd,"result":result})
        # Borrowed fd remains valid after metadata and after unlink.
        os.unlink(plain);os.unlink(hard);config=case(real=True,initial=2 if forced_fallback else 0,mode=0,fd=descriptor,path="")
        reference=expected(config,"actual-unlinked-descriptor",(descriptor,));result=native.call(0,descriptor,b"")
        assert [result]==reference["results"] and result["fields"]["nlink"]==0;os.fstat(descriptor)
        rows.append({"mode":0,"unlinked_borrowed_fd":True,"result":result})
    finally:os.close(descriptor)
    return rows

def raw_controls(module,native):
    rows=[];config=case()
    for output_size,work_size in ((223,1033),(224,1032),(0,0)):
        out=module.Guarded(output_size);work=module.Guarded(work_size)
        ctypes.memset(out.address,0xa5,output_size);ctypes.memset(work.address,0x5a,work_size)
        path=bytes.fromhex(config["path"]);wire=b"PJRSMQ01"+module.words(1,1,(-100)&MASK,len(path),0,0,0)+path
        assert module.call(native.image,wire,out,work)==SHORT
        assert out.read()==b"\xa5"*output_size and work.read()==b"\x5a"*work_size
        rows.append({"case":"short-before-any-mutation","output":output_size,"work":work_size});out.close();work.close()
    task=Task(module,native,config)
    try:
        snapshot=task.work.read();output=task.out.read()
        for offset,value in ((16,3),(24,1<<31),(40,1),(48,1),(56,1)):
            wire=bytearray(task.wire);struct.pack_into("<Q",wire,8,2);struct.pack_into("<Q",wire,offset,value)
            assert module.call(native.image,bytes(wire),task.out,task.work)==INVALID
            assert task.work.read()==snapshot and task.out.read()==output
            rows.append({"case":"invalid-envelope-no-mutation","offset":offset,"value":value})
        for offset,value in ((136,2),(144,7),(192,2),(200,3),(208,4096),(216,1)):
            module.put(task.work.address,offset,value);changed=task.work.read()
            wire=task.wire[:8]+module.words(2)+task.wire[16:]
            assert module.call(native.image,wire,task.out,task.work)==INVALID
            assert task.work.read()==changed and task.out.read()==output
            ctypes.memmove(task.work.address,snapshot,len(snapshot));rows.append({"case":"invalid-effect-no-mutation","offset":offset})
    finally:task.close()
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","native","rust-source","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();args.output=args.output.absolute();args.output.mkdir()
    qualifier=Path(__file__).with_name("qualify_observation_audit_worker.py")
    module=type(sys)("qualified_audit_metadata_support");exec(compile(qualifier.read_bytes(),str(qualifier),"exec"),module.__dict__)
    compiler,construction,images,captured,retained=module.admission(args.runtime,args.hepta,args.cold,args.native,args.output)
    own={Path(__file__):Path(__file__).read_bytes(),qualifier:qualifier.read_bytes(),
        Path(__file__).with_name("statx_test_oracle.rs.in"):Path(__file__).with_name("statx_test_oracle.rs.in").read_bytes(),
        args.rust_source:args.rust_source.read_bytes()}
    try:
        oracle,oracle_proof=oracle_build(args.runtime,args.rust_source,args.output)
        common,library,test_proof=build_observed(args.runtime,args.output)
        observed=Native(common,library,images["metadata"],True)
        scripted,expected=differential(module,observed,oracle,args.output)
        production=Native(args.native/construction["common_library"],args.native/construction["library"],images["metadata"])
        assert production.cell!=observed.cell
        real=physical(production,expected,args.output)
        fallback=physical(production,expected,args.output,True)
        controls=raw_controls(module,observed)
        compiler._recheck()
        assert all((args.runtime/name).read_bytes()==raw for name,raw in captured.items())
        assert all(path.read_bytes()==raw for path,raw in retained.items())
        assert all(path.read_bytes()==raw for path,raw in own.items())
        result={"schema":"hepta.runtime.shared-statx-metadata-qualification.v1","status":"PASS",
            "oracle":oracle_proof,"scripted":scripted,"production_files":real,"production_forced_fallback_files":fallback,
            "raw_controls":controls,"test_only_atomic_reset_carrier":test_proof,
            "construction":pin((args.native/"CONSTRUCTION.json").read_bytes()),
            "terminal_sources_and_inputs_unchanged":True,"qualification_sources":{str(p):pin(v) for p,v in own.items()},
            "actual_original_functions_and_native_image_executed":True,"public_route_qualified":False}
        (args.output/"RESULT.json").write_bytes(encoded(result))
        print(json.dumps({"status":"PASS","scripted":len(scripted),"production_files":len(real)+len(fallback),"raw_controls":len(controls)}),flush=True)
    finally:
        for image in images.values():image.close()
if __name__=="__main__":main()
