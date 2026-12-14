#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the no-libc mkdir carrier with its original C and Rust API.

The complete existing HIA image is admitted through the original compiler and
audit construction reader. This gate does not register a public route or attest
that an installed execution graph already borrows the new explicit anchor.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import time
import traceback
from types import ModuleType

P=ctypes.c_void_p
Q=ctypes.c_uint64
IMAGE=ctypes.CFUNCTYPE(Q,P,Q,P,Q,P,Q)
INVALID,SHORT,PENDING=0xffffffff,0xfffffffe,0xfffffffd
PREFIX="authoring/public_process_v1/"
TESTS="tests/hia_native/public_process_observation/"
SUPPORT_SHA="7d4c0bfae6d7ab4f4e458d415887bba384b8cc22dfe0ed011c4b29800a20ee4a"
HELPER_SHA="54da58af915dae0e3dd3b3020d991df2df67765111f32fd097c48761ccb49b14"
AVAILABILITY_SHA="c35da90361e0658f5a53959f0b4aeea03d4a3a8770e10b75afd8e490f46bab1a"

def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def words(*values):
    return struct.pack("<"+"Q"*len(values),*values)
def put(raw,offset,value):
    struct.pack_into("<Q",raw,offset,value)
def write(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")

class Guard:
    def __init__(self):
        self.raw={}
    def capture(self,path,expected=None):
        path=Path(path).absolute()
        raw=path.read_bytes()
        if expected is not None:
            assert identity(raw)==expected,(str(path),identity(raw),expected)
        if path in self.raw:
            assert self.raw[path]==raw,("changed input",str(path))
        self.raw[path]=raw
        return raw
    def recheck(self):
        for path,raw in self.raw.items():
            assert path.read_bytes()==raw,("changed input",str(path))
    def identities(self):
        return {str(path):identity(raw) for path,raw in self.raw.items()}

def module(path,guard,name,expected=None):
    raw=guard.capture(path)
    if expected is not None:
        assert identity(raw)["sha256"]==expected
    result=ModuleType(name)
    result.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),result.__dict__)
    guard.recheck()
    return result

EXPORTS=r'''
.intel_syntax noprefix
.section .text
.global test_native_mkdir
test_native_mkdir: jmp runtime_observation_audit_mkdir_native
.global test_native_anchor_init
test_native_anchor_init: jmp hia_runtime_statx_native_init
.global test_native_anchor_load
test_native_anchor_load: jmp hia_runtime_statx_native_load
.global test_native_anchor_store
test_native_anchor_store: jmp hia_runtime_statx_native_store
.section .note.GNU-stack,"",@progbits
'''

RUST=r'''
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStringExt;
fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let path = OsString::from_vec(input);
    let (kind, error): (u64, u64) = match std::fs::create_dir_all(&path) {
        Ok(()) => (0, 0),
        Err(error) => match error.raw_os_error() {
            Some(number) => (1, u64::try_from(number).unwrap()),
            None => {
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                (2, 0)
            }
        }
    };
    let mut output = Vec::from(&b"PJAUMR01"[..]);
    for word in [kind, error, 0] { output.extend_from_slice(&word.to_le_bytes()); }
    io::stdout().write_all(&output).unwrap();
}
'''

class Build:
    def __init__(self,args,guard):
        self.args,self.guard,self.rows,self.selected=args,guard,[],{}
        self.tools={}
        for name in ("as","ld","readelf","nm"):
            selected=shutil.which(name)
            assert selected is not None,name
            path=Path(selected).resolve(strict=True)
            self.tools[name]=path
            self.selected[name]=dict(selected=selected,resolved=str(path),
                identity=identity(guard.capture(path)))
        self.search_path=os.environ.get("PATH")
    def run(self,label,argv,*,cwd=None,environment=None,data=None,timeout=30):
        out=self.args.output
        stdout,stderr=out/(label+".stdout"),out/(label+".stderr")
        started=time.monotonic_ns()
        with stdout.open("xb") as so,stderr.open("xb") as se:
            result=subprocess.run(list(map(str,argv)),input=data,stdout=so,stderr=se,
                cwd=cwd,env=environment,timeout=timeout)
        row=dict(label=label,argv=list(map(str,argv)),cwd=str(cwd) if cwd else None,
            exit_code=result.returncode,timeout_seconds=timeout,
            elapsed_ns=time.monotonic_ns()-started,
            stdout_path=str(stdout),stdout=identity(self.guard.capture(stdout)),
            stderr_path=str(stderr),stderr=identity(self.guard.capture(stderr)))
        if data is not None:
            path=out/(label+".input")
            path.write_bytes(data)
            row["input_path"]=str(path)
            row["input"]=identity(self.guard.capture(path))
        self.rows.append(row)
        assert result.returncode==0,(row,stderr.read_text(errors="replace"))
        return stdout.read_bytes()
    def carrier(self):
        args,out=self.args,self.args.output
        paths=[args.runtime/(PREFIX+"observation_audit_mkdir_native_bridge.S"),
               args.availability/"statx_availability_native_bridge.S"]
        assert identity(self.guard.capture(paths[1]))["sha256"]==AVAILABILITY_SHA
        for path in (args.runtime/(PREFIX+"observation_audit_mkdir_native_bridge.h"),
                     args.availability/"statx_metadata_native_bridge.h"):
            self.guard.capture(path)
        objects=[]
        for i,path in enumerate(paths):
            self.guard.capture(path)
            obj=out/("production-"+str(i)+".o")
            self.run("assemble-"+str(i),[self.tools["as"],"--64","-o",obj,path])
            self.guard.capture(obj)
            objects.append(obj)
        elf=out/"mkdir-native.elf"
        self.run("production-link",[self.tools["ld"],"-nostdlib","-static",
            "--no-dynamic-linker","-z","noexecstack","-e",
            "runtime_observation_audit_mkdir_native","-Ttext=0x100000",
            "-o",elf,*objects])
        raw=self.guard.capture(elf)
        headers=self.run("production-program-headers",[self.tools["readelf"],"-lW",elf])
        relocs=self.run("production-relocations",[self.tools["readelf"],"-rW",elf])
        dynamic=self.run("production-dynamic",[self.tools["readelf"],"-dW",elf])
        self.run("production-sections",[self.tools["readelf"],"-SW",elf])
        self.run("production-symbols",[self.tools["nm"],"-an",elf])
        assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
        assert b"There are no relocations" in relocs and b"There is no dynamic section" in dynamic
        offset=struct.unpack_from("<Q",raw,40)[0]
        size,count,names=struct.unpack_from("<HHH",raw,58)
        sections=[struct.unpack_from("<IIQQQQIIQQ",raw,offset+i*size) for i in range(count)]
        strings=raw[sections[names][4]:sections[names][4]+sections[names][5]]
        allocated=[(strings[e[0]:].split(b"\0",1)[0].decode(),e[2],e[5])
            for e in sections if e[2]&2 and e[5]]
        assert len(allocated)==1 and allocated[0][0]==".text" and allocated[0][1]==6,allocated
        source=out/"test-exports.S"
        source.write_text(EXPORTS)
        self.guard.capture(source)
        shim=out/"test-exports.o"
        self.run("assemble-test-exports",[self.tools["as"],"--64","-o",shim,source])
        self.guard.capture(shim)
        library=out/"mkdir-native-test.so"
        self.run("test-library",[self.tools["ld"],"-shared","-z","defs","-z","noexecstack",
            "-o",library,*objects,shim])
        self.guard.capture(library)
        dynamic=self.run("test-library-dynamic",[self.tools["readelf"],"-dW",library])
        assert b"NEEDED" not in dynamic
        return library,dict(production_elf=dict(path=str(elf),identity=identity(raw)),
            production_nonempty_allocated_sections=allocated,
            test_library=dict(path=str(library),identity=identity(library.read_bytes())),
            no_libc_or_tls_in_production=True,anchor_translation_units=1)
    def recheck(self):
        assert os.environ.get("PATH")==self.search_path
        for name,row in self.selected.items():
            assert shutil.which(name)==row["selected"]
            assert str(Path(row["selected"]).resolve(strict=True))==row["resolved"]
        self.guard.recheck()

class Anchor(ctypes.Structure):
    _fields_=[("self",Q),("magic",Q),("value",ctypes.c_ubyte),
              ("reserved",ctypes.c_ubyte*15)]

def bind(library,name,arguments,result):
    fn=getattr(library,name)
    fn.argtypes=arguments
    fn.restype=result
    return fn

class Carriers:
    def __init__(self,args,construction,library,images):
        self.common=ctypes.CDLL(str(args.audit_build/construction["common_library"]),mode=ctypes.RTLD_GLOBAL)
        self.original=ctypes.CDLL(str(args.audit_build/construction["library"]))
        self.native=ctypes.CDLL(str(library))
        self.image=images["mkdir"]._address
        signature=[P,P,P,Q,P,Q]
        self.old=bind(self.original,"runtime_observation_audit_mkdir",signature,ctypes.c_uint32)
        self.new=bind(self.native,"test_native_mkdir",signature,ctypes.c_uint32)
        self.global_cell=bind(self.common,"hia_runtime_statx_global",[],P)
        self.old_load=bind(self.common,"hia_runtime_statx_load",[P,ctypes.POINTER(Q)],ctypes.c_int)
        self.old_store=bind(self.common,"hia_runtime_statx_store",[P,Q],ctypes.c_int)
        self.init=bind(self.native,"test_native_anchor_init",[P],ctypes.c_int)
        self.load=bind(self.native,"test_native_anchor_load",[P,ctypes.POINTER(Q)],ctypes.c_int)
        self.store=bind(self.native,"test_native_anchor_store",[P,Q],ctypes.c_int)
        self.anchor=Anchor()
        assert ctypes.sizeof(self.anchor)==32
        assert self.init(ctypes.byref(self.anchor))==0
        self.cell=self.global_cell()
        assert self.cell and self.states()==(0,0)
    def states(self):
        a,b=Q(99),Q(99)
        assert self.old_load(self.cell,ctypes.byref(a))==0
        assert self.load(ctypes.byref(self.anchor),ctypes.byref(b))==0
        return a.value,b.value
    def fallback(self):
        assert self.old_store(self.cell,2)==0
        assert self.store(ctypes.byref(self.anchor),2)==0
        assert self.init(ctypes.byref(self.anchor))==0 and self.states()==(2,2)
    def call(self,which,path,capacity=32,image=None,wire=None):
        request=wire if wire is not None else b"PJAUMQ01"+words(1,0,len(path),0,0,0,0)+path
        source=ctypes.create_string_buffer(request)
        result=ctypes.create_string_buffer(32)
        ctypes.memset(result,0xa5,32)
        fn,cell=(self.old,self.cell) if which=="c" else (self.new,ctypes.byref(self.anchor))
        code=fn(self.image if image is None else ctypes.cast(image,P),cell,
            source,len(request),result,capacity)
        assert source.raw[:len(request)]==request
        if code!=32:
            assert result.raw==b"\xa5"*32
        return code,result.raw

def fixture(root,spec):
    root.mkdir()
    for name in spec.get("dirs",[]):
        (root/name).mkdir(parents=True,exist_ok=True)
    for name in spec.get("files",[]):
        (root/name).write_bytes(b"original file\n")
    for name,target in spec.get("links",[]):
        os.symlink(target,root/name)
    if spec.get("denied"):
        (root/"locked").mkdir()
        (root/"locked").chmod(0o555)

def snapshot(root):
    rows=[]
    def visit(path,relative):
        st=os.lstat(path)
        row=dict(path_hex=relative.hex(),mode=stat.S_IMODE(st.st_mode),
            kind=stat.S_IFMT(st.st_mode),uid=st.st_uid,gid=st.st_gid)
        if stat.S_ISLNK(st.st_mode):
            row["target_hex"]=os.readlink(path).hex()
        elif stat.S_ISREG(st.st_mode):
            row["content"]=identity(Path(os.fsdecode(path)).read_bytes())
        rows.append(row)
        if stat.S_ISDIR(st.st_mode):
            for entry in sorted(os.scandir(path),key=lambda e:e.name):
                visit(entry.path,entry.name if not relative else relative+b"/"+entry.name)
    visit(os.fsencode(root),b"")
    return rows

def cases():
    return [
        dict(name="empty",path=b""),dict(name="current",path=b"."),
        dict(name="parent",path=b".."),dict(name="root",path=b"/"),
        dict(name="single",path=b"new"),dict(name="nested",path=b"a/b/c"),
        dict(name="repeated-separators",path=b"a//b///c/"),
        dict(name="current-components",path=b"a/./b/./c"),
        dict(name="parent-components",path=b"a/../b/c"),
        dict(name="absolute",path=b"a/b",absolute=True),
        dict(name="double-leading-separator",path=b"a/b",absolute=True,double=True),
        dict(name="existing-directory",path=b"a/b",dirs=["a/b"]),
        dict(name="existing-file",path=b"file",files=["file"]),
        dict(name="file-parent",path=b"file/child",files=["file"]),
        dict(name="file-trailing-separator",path=b"file/",files=["file"]),
        dict(name="symlink-directory",path=b"link",dirs=["real"],links=[("link","real")]),
        dict(name="symlink-parent",path=b"link/child",dirs=["real"],links=[("link","real")]),
        dict(name="symlink-file",path=b"link",files=["file"],links=[("link","file")]),
        dict(name="dangling-final-symlink",path=b"link",links=[("link","missing")]),
        dict(name="dangling-parent-symlink",path=b"link/child",links=[("link","missing")]),
        dict(name="symlink-loop",path=b"link",links=[("link","link")]),
        dict(name="embedded-nul",path=b"prefix\0suffix"),
        dict(name="invalid-utf8",path=b"raw-\xff/child-\xfe"),
        dict(name="long-component",path=b"x"*256),
        dict(name="permission-denied",path=b"locked/child",denied=True),
        dict(name="private-umask",path=b"a/b",umask=0o077),
    ]

def rust_oracle(args,guard,build):
    helper=module(args.runtime/(TESTS+"qualify_helper_process.py"),guard,"native_mkdir_rust_support",HELPER_SHA)
    author_path=args.runtime/(PREFIX+"author_helper_process.py")
    guard.capture(author_path)
    author,captured=helper.authority(args.runtime)
    for name,raw in captured.items():
        guard.capture(args.runtime/name,identity(raw))
    inputs=helper.InputGuard()
    context=helper.rust_context(args,inputs,author,args.output/"rust")
    source=args.output/"original-create-dir-all.rs"
    source.write_text(RUST)
    guard.capture(source)
    executable=args.output/"original-create-dir-all"
    sysroot=Path(context["rustc"]).parent.parent
    library=sysroot/"lib/rustlib/x86_64-unknown-linux-gnu/lib"
    std_inputs={}
    for path in sorted(library.glob("*.rlib")):
        std_inputs[str(path)]=identity(guard.capture(path))
    assert any(Path(name).name.startswith("libstd-") for name in std_inputs)
    unix=sysroot/"lib/rustlib/src/rust/library/std/src/sys/fs/unix.rs"
    assert identity(guard.capture(unix))["sha256"]=="77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d"
    build.run("rust-build",[context["rustc"],"--sysroot",sysroot,"--edition=2024",
        "-C","opt-level=0","-C","debug-assertions=yes","-C","overflow-checks=yes",
        "-o",executable,source],environment=context["environment"],timeout=120)
    guard.capture(executable)
    inputs.recheck()
    return executable,inputs,dict(source=identity(source.read_bytes()),
        executable=dict(path=str(executable),identity=identity(executable.read_bytes())),
        toolchain=context["report"],rust_version=context["rust"],
        target_standard_libraries=std_inputs,api="std::fs::create_dir_all")

def physical(args,guard,build,carrier,executable):
    assert os.geteuid()!=0,"permission comparison requires the original ordinary user"
    original_cwd=Path.cwd()
    original_umask=os.umask(0o022)
    rows=[]
    snapshots={}
    initial_fds=set(os.listdir("/proc/self/fd"))
    try:
        for phase in ("normal","forced-fallback"):
            if phase=="forced-fallback":
                carrier.fallback()
            for spec in cases():
                prefix=phase+"-"+spec["name"]
                answers={}
                states_before=carrier.states()
                for which in ("rust","c","native"):
                    root=args.output/(prefix+"-"+which)
                    fixture(root,spec)
                    before=snapshot(root)
                    path=spec["path"]
                    if spec.get("absolute"):
                        path=os.fsencode(root)+b"/"+path
                        if spec.get("double"):
                            path=b"/"+path
                    os.umask(spec.get("umask",0o022))
                    os.chdir(root)
                    if which=="rust":
                        result=build.run(prefix+"-rust",[executable],cwd=root,data=path)
                        assert len(result)==32 and result[:8]==b"PJAUMR01"
                    else:
                        code,result=carrier.call(which,path)
                        assert code==32,(prefix,which,hex(code))
                    os.chdir(original_cwd)
                    os.umask(0o022)
                    after=snapshot(root)
                    snapshots[str(root)]=after
                    evidence=args.output/(prefix+"-"+which+".json")
                    write(evidence,dict(path_hex=path.hex(),before=before,after=after,result_hex=result.hex()))
                    guard.capture(evidence)
                    answers[which]=dict(result=result,snapshot=after)
                assert answers["rust"]==answers["c"]==answers["native"],(prefix,answers)
                states_after=carrier.states()
                assert states_after[0]==states_after[1]
                rows.append(dict(case=prefix,result_hex=answers["rust"]["result"].hex(),
                    state_before=list(states_before),state_after=list(states_after),
                    actual_filesystem_equal=True,original_rust_api_equal=True))
        assert set(os.listdir("/proc/self/fd"))==initial_fds
    finally:
        os.chdir(original_cwd)
        os.umask(original_umask)
    return rows,snapshots

def mechanical(carrier):
    rows=[]
    outputs=[
        ("valid-success",b"PJAUMR01"+words(0,0,0),32,32),
        ("valid-error",b"PJAUMR01"+words(1,17,0),32,32),
        ("valid-invalid-input",b"PJAUMR01"+words(2,0,0),32,32),
        ("bad-output-magic",b"BADMAGIC"+words(0,0,0),32,INVALID),
        ("bad-output-kind",b"PJAUMR01"+words(3,0,0),32,INVALID),
        ("bad-output-reserved",b"PJAUMR01"+words(0,0,1),32,INVALID),
        ("high-half-success",b"PJAUMR01"+words(0,0,0),0x100000020,INVALID),
        ("high-half-error",bytes(32),0x1ffffffff,INVALID),
        ("short-status",bytes(32),SHORT,SHORT),
        ("invalid-status",bytes(32),INVALID,INVALID),
        ("small-return",bytes(32),1,INVALID),
        ("zero-return",bytes(32),0,INVALID),
    ]
    for name,answer,code,expected in outputs:
        @IMAGE
        def fake(s,n,o,c,w,z):
            ctypes.memmove(o,answer,32)
            return code
        actual=[carrier.call(which,b"",image=fake) for which in ("c","native")]
        assert actual[0]==actual[1] and actual[0][0]==expected,(name,actual)
        rows.append(dict(case=name,code=expected,original_c_equal=True,actual_hia_image=False))
    mutations=[
        ("bad-frame-magic",0,0),("zero-sequence",8,0),("jump-sequence",8,2),
        ("zero-action",16,0),("unknown-action",16,7),("load-position",24,1),
        ("load-count",32,1),("load-argument",40,1),
    ]
    mutations += [("reserved-"+str(at),at,1) for at in range(48,96,8)]
    mutations += [("store-zero",40,0),("store-out-of-range",40,3)]
    for name,at,value in mutations:
        action=6 if name.startswith("store-") else 5
        @IMAGE
        def fake(s,n,o,c,w,z):
            frame=bytearray(b"PJAUMFX1"+words(1,action,0,0,0,0,0,0,0,0,0))
            put(frame,at,value)
            ctypes.memmove(w+96,bytes(frame),96)
            return PENDING
        actual=[carrier.call(which,b"",image=fake) for which in ("c","native")]
        assert actual[0]==actual[1] and actual[0][0]==INVALID,(name,actual)
        rows.append(dict(case=name,code=INVALID,original_c_equal=True,actual_hia_image=False))
    for name,position,count,terminator in (
        ("path-start-outside",522,0,0),
        ("path-extent-outside",512,10,0),
        ("path-extent-overflow",512,(1<<64)-1,0),
        ("path-nonzero-terminator",512,0,1),
        ("path-interior-nul",512,1,0),
    ):
        @IMAGE
        def fake(s,n,o,c,w,z):
            frame=b"PJAUMFX1"+words(1,1,position,count,511,0,0,0,0,0,0)
            ctypes.memmove(w+96,frame,96)
            if terminator:
                ctypes.c_ubyte.from_address(w+512).value=terminator
            return PENDING
        actual=[carrier.call(which,b"",image=fake) for which in ("c","native")]
        assert actual[0]==actual[1] and actual[0][0]==INVALID,(name,actual)
        rows.append(dict(case=name,code=INVALID,original_c_equal=True,actual_hia_image=False))
    # These controls execute the actual admitted unchanged HIA image.
    good=b"PJAUMQ01"+words(1,0,0,0,0,0,0)
    for name,wire,cap,expected in (
        ("short-output",good,31,SHORT),
        ("short-input",good[:63],32,INVALID),
        ("wrong-length",good+b"x",32,INVALID),
        ("invalid-request-magic",b"BADMAGIC"+good[8:],32,INVALID),
        ("invalid-operation",good[:8]+words(0)+good[16:],32,INVALID),
        ("invalid-reserved",good[:32]+words(1)+good[40:],32,INVALID),
    ):
        actual=[carrier.call(which,b"",capacity=cap,wire=wire) for which in ("c","native")]
        assert actual[0]==actual[1] and actual[0][0]==expected,(name,actual)
        rows.append(dict(case=name,code=expected,original_c_equal=True,actual_hia_image=True))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","audit-build","availability","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","audit_build","availability"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute()
    args.output.mkdir()
    guard=Guard()
    images={}
    result=dict(schema="hepta.runtime.observation-audit-mkdir-native.v1",status="FAIL")
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):
            assert not os.environ.get(name),name
        guard.capture(Path(__file__))
        assert Path(__file__).read_bytes()==guard.capture(args.runtime/(TESTS+Path(__file__).name))
        support=module(args.runtime/(TESTS+"finish_support.py"),guard,"mkdir_normal_audit_admission",SUPPORT_SHA)
        compiler,construction,images,_=support.admit_audit(args.runtime,args.hepta,args.cold,
            args.audit_build,args.output,guard)
        builder=Build(args,guard)
        library,proof=builder.carrier()
        executable,oracle_inputs,oracle=rust_oracle(args,guard,builder)
        carriers=Carriers(args,construction,library,images)
        physical_rows,fixtures=physical(args,guard,builder,carriers,executable)
        controls=mechanical(carriers)
        for root,expected in fixtures.items():
            assert snapshot(Path(root))==expected,root
        oracle_inputs.recheck()
        compiler._recheck()
        builder.recheck()
        guard.recheck()
        result.update(status="PASS",actual_hia_image_executed=True,
            physical_comparisons=physical_rows,physical_count=len(physical_rows),
            mechanical_controls=controls,mechanical_count=len(controls),
            construction=proof,commands=builder.rows,actual_tools=builder.selected,
            original_rust=oracle,original_rust_inputs=oracle_inputs.identities(),
            original_rust_missing_inputs=sorted(map(str,oracle_inputs.missing)),
            compiler_admission=compiler.authority,
            original_audit_construction=dict(path=str(args.audit_build/"CONSTRUCTION.json"),
                identity=identity(guard.raw[(args.audit_build/"CONSTRUCTION.json").absolute()])),
            qualification_inputs=guard.identities(),fixture_snapshots=fixtures,
            all_inputs_terminal_reread=True,actual_persistent_filesystem=True,
            shared_anchor_explicit_and_not_reset=True,production_single_text_carrier=True,
            installed_public_route_qualified=False,whole_execution_graph_qualified=False,
            normal_and_forced_fallback_are_distinct_domains=True)
    except BaseException as error:
        result.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc())
        raise
    finally:
        for image in images.values():
            image.close()
        write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",output=str(args.output),
        physical=result["physical_count"],controls=result["mechanical_count"])),flush=True)

if __name__=="__main__":
    main()
