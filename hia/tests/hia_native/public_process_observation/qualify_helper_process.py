#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify original helper tests and actual HIA-owned sealed child processes."""
import argparse
import ast
from contextlib import ExitStack
import ctypes
import fcntl
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import re
import resource
import struct
import subprocess
import sys
import time
import tomllib
import traceback
from types import ModuleType

PTR=ctypes.c_void_p
U64=ctypes.c_uint64
INVALID,SHORT,WAIT=0xffffffff,0xfffffffe,0xffffffdf
PREFIX="authoring/public_process_v1/"
TEST_PREFIX="tests/hia_native/public_process_observation/"
LOAD_INPUTS={
    TEST_PREFIX+"qualify_controller_startup.py":dict(bytes=29923,sha256="320f47aa73d00ec89ac024fb23c887f15cdfb4202e41b8cacedc28a3d714d92b"),
    TEST_PREFIX+"qualify_binding.py":dict(bytes=21388,sha256="6ec2f84404b56bc3795bcee5dc0d9dc4871d2f3c8884488927106c3625446126"),
    "scripts/hia_native_loader.py":dict(bytes=12849,sha256="367d600d808eaf95fe4e76d8d999b29ba46f1a3969e79fe20b70e23f79a48e96"),
}
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def pack(*values):return struct.pack("<"+"Q"*len(values),*values)
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")

class InputGuard:
    """Freeze exactly the bytes consumed by this qualification and reread them."""
    def __init__(self):self.raw={};self.missing=set()
    def capture(self,path,expected=None):
        path=Path(path).absolute();raw=path.read_bytes()
        if expected is not None:assert pin(raw)==expected,(str(path),pin(raw),expected)
        if path in self.raw:assert self.raw[path]==raw,("input changed",str(path))
        self.raw[path]=raw;return raw
    def process(self,row):
        for stream in ("stdout","stderr"):self.capture(row[stream+"_path"],row[stream])
    def absent(self,path):
        path=Path(path).absolute();assert not os.path.lexists(path);self.missing.add(path)
    def recheck(self):
        assert all(path.read_bytes()==raw for path,raw in self.raw.items()),"qualification input changed"
        assert all(not os.path.lexists(path) for path in self.missing),"absent qualification path appeared"
    def identities(self):return {str(path):pin(raw) for path,raw in self.raw.items()}

def build_sources():
    paths={PREFIX+name for name in ("author_helper_process.py","helper_process_owner.pseudo",
        "helper_process_registry.pseudo","helper_process_shutdown.pseudo","helper_process_common.pseudo",
        "helper_process_diagnostic.pseudo","helper_process_carrier.c","helper_process_carrier.h")}
    paths.update(("src/mcp/hia_helper_process.rs","src/mcp/hia_helper_process_tests.rs",
        "authoring/public_publication_v1/source_support.py","native/canonical_path.hepta",
        "scripts/public_hia_service_compiler.py","native/public_hia_service_compiler.json",
        "scripts/hia_native_loader.py","Cargo.toml","Cargo.lock"))
    paths.update(TEST_PREFIX+name for name in ("build_helper_process.py","qualify_controller_startup.py",
        "qualify_binding.py","qualify_helper_process.py","qualify_helper_process_spawn.py",
        "helper_process_spawn_probe.rs","helper_process_spawn_interpose.c"))
    for role in ("registry","owner","shutdown","diagnostic"):
        stem=PREFIX+"staged/public_process_helper_process_"+role+"_v1"
        paths.update((stem+".hepta",stem+"_composition.json"))
    return paths

def selected_source(raw,name,constant=False,class_definition=False):
    """Select a unique complete original top-level item without importing tests."""
    text=raw.decode();module=ast.parse(text);matches=[]
    for item in module.body:
        if constant:
            if isinstance(item,ast.Assign) and len(item.targets)==1 and isinstance(item.targets[0],ast.Name) and item.targets[0].id==name:
                assert isinstance(item.value,ast.Constant) and isinstance(item.value.value,str)
                matches.append(item)
        elif isinstance(item,ast.ClassDef if class_definition else ast.FunctionDef) and item.name==name:
            assert not item.decorator_list
            matches.append(item)
    assert len(matches)==1,(name,len(matches))
    return ast.get_source_segment(text,matches[0]).encode()

class NativeInputs:
    """Admit the full construction tuple before mapping any native image."""
    def __init__(self,args):
        self.guard=InputGuard();self.runtime=args.runtime;self.build=args.build
        self.construction=self.guard.capture(args.build/"CONSTRUCTION.json")
        construction=json.loads(self.construction);self.metadata=construction
        assert construction["schema"]=="hepta.runtime.helper-process-build.v2"
        assert construction["status"]=="PASS" and construction["public_route_qualified"] is False
        assert construction["author_regeneration_byte_exact"] is True
        assert set(construction["sources"])==build_sources()
        self.sources=construction["sources"]
        for name,row in self.sources.items():self.guard.capture(args.runtime/name,row)
        for name,row in LOAD_INPUTS.items():self.guard.capture(args.runtime/name,row)
        admission=self.guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"])
        proof=json.loads(admission)
        profile_raw=self.guard.capture(args.runtime/"native/public_hia_service_compiler.json")
        profile=json.loads(profile_raw)
        assert pin(profile_raw)["sha256"]==proof["profile"]["sha256"]
        assert proof["original_complete_admission_executed"] is True
        assert proof["source_identity"]["commit"]==profile["source_commit"]
        assert proof["source_identity"]["tree"]==profile["source_tree"]
        assert proof["compiler"]==profile["compiler"]
        assert len(proof["original_physical_phase_readback"])==profile["native_cold"]["phase_count"]
        assert set(construction["components"])=={"owner","registry","shutdown","diagnostic"}
        for role,row in construction["components"].items():
            name=PREFIX+"staged/public_process_helper_process_"+role+"_v1.hepta"
            assert row["source_path"]==name and row["source"]==self.sources[name]
            path=(args.build/row["manifest"]).resolve(strict=True);path.relative_to(args.build)
            metadata=json.loads(self.guard.capture(path,row["manifest_identity"]))
            assert metadata["source_sha256"]==row["source"]["sha256"]
            assert metadata["image_sha256"]==row["image_identity"]["sha256"]
            assert metadata["compiler_commit"]==profile["source_commit"]
            assert metadata["compiler_sha256"]==profile["compiler"]["sha256"]
            for member,expected in (("source",row["source"]),("image",row["image_identity"])):
                assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",metadata[member])
                self.guard.capture(path.parent/metadata[member],expected)
        assert set(construction["libraries"])=={"production","observed"}
        for mode,item in construction["libraries"].items():
            assert item["path"]=="helper-process-"+mode+".so"
            self.guard.capture(args.build/item["path"],item["identity"])
        self.selections=[]
        for file,name,constant,class_definition in ((TEST_PREFIX+"qualify_binding.py","sha",False,False),
            (TEST_PREFIX+"qualify_controller_startup.py","LOADER_PIN",True,False),
            (TEST_PREFIX+"qualify_controller_startup.py","load_images",False,False),
            (TEST_PREFIX+"qualify_controller_startup.py","Guarded",False,True),
            (TEST_PREFIX+"qualify_controller_startup.py","native_call",False,False)):
            raw=self.guard.raw[(args.runtime/file).absolute()]
            selected=selected_source(raw,name,constant,class_definition)
            self.selections.append(dict(path=file,name=name,original=pin(raw),selected=pin(selected),
                execution_filename=str(args.runtime/file)))
        self.guard.recheck()
    def load(self):
        # Execute the complete original load_images function and its complete
        # original sha helper. Unrelated role/preflight tests are not imported.
        scope=dict(json=json,hashlib=hashlib,ModuleType=ModuleType,ctypes=ctypes,mmap=mmap,
                   __name__="helper_original_selected_loader")
        for row in self.selections:
            raw=self.guard.raw[(self.runtime/row["path"]).absolute()]
            selected=selected_source(raw,row["name"],row["name"]=="LOADER_PIN",row["name"]=="Guarded")
            assert pin(selected)==row["selected"]
            exec(compile(selected,row["execution_filename"],"exec",dont_inherit=True),scope)
        self.guard.recheck()
        images=scope["load_images"](self.runtime,self.build)
        self.guard.recheck()
        self.scope=scope
        return images
    def recheck(self):self.guard.recheck()
    def report(self):return dict(inputs=self.guard.identities(),selected_original_items=self.selections)

def rust_context(args,inputs,author,cwd):
    sysroot=Path(subprocess.check_output(["rustc","+1.95.0","--print","sysroot"],text=True).strip()).resolve(strict=True)
    rustc=sysroot/"bin/rustc";cargo=sysroot/"bin/cargo"
    inputs.capture(rustc);inputs.capture(cargo)
    rust=subprocess.check_output([rustc,"-Vv"],text=True)
    cargo_version=subprocess.check_output([cargo,"-Vv"],text=True)
    assert "commit-hash: "+author.AUTHORITIES["rust_commit"] in rust
    assert "host: x86_64-unknown-linux-gnu" in rust and "cargo 1.95.0 " in cargo_version
    for row in author.AUTHORITIES["rust_std"]:
        inputs.capture(sysroot/"lib/rustlib/src/rust/library"/row["name"],{k:row[k] for k in ("bytes","sha256")})
    # The oracle manifest supplies the retained opt/debug/overflow profile.
    # Refuse ambient selectors that could override that declared profile.
    for name,value in os.environ.items():
        assert not (value and (name.startswith("CARGO_PROFILE_") or name in
            ("RUSTC_BOOTSTRAP","RUSTC_FORCE_UNSTABLE","RUSTC_FORCE_INCREMENTAL"))),name
    configs={}
    folders=[Path(cwd).absolute(),*Path(cwd).absolute().parents]
    cargo_home=Path(os.environ.get("CARGO_HOME",str(Path.home()/".cargo"))).absolute()
    paths={cargo_home/name for name in ("config","config.toml")}
    paths.update(folder/".cargo"/name for folder in folders for name in ("config","config.toml"))
    for path in sorted(paths):
        if path.exists():
            raw=inputs.capture(path);config=tomllib.loads(raw.decode())
            assert not ({"build","target","env","profile","unstable"}&set(config)),str(path)
            configs[str(path)]=pin(raw)
        else:inputs.absent(path)
    environment=dict(os.environ)
    settings={"RUSTUP_TOOLCHAIN":"1.95.0","RUSTC":str(rustc),"CARGO_BUILD_RUSTC":str(rustc),
        "RUSTC_WRAPPER":"","RUSTC_WORKSPACE_WRAPPER":"","CARGO_BUILD_RUSTC_WRAPPER":"",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER":"","RUSTFLAGS":"","CARGO_ENCODED_RUSTFLAGS":"",
        "CARGO_BUILD_RUSTFLAGS":"","CARGO_BUILD_TARGET":"x86_64-unknown-linux-gnu"}
    environment.update(settings)
    return dict(rust=rust,cargo=cargo,cargo_version=cargo_version,rustc=rustc,environment=environment,
        report=dict(rustc_path=str(rustc),rustc_identity=pin(inputs.raw[rustc.absolute()]),
            cargo_path=str(cargo),cargo_identity=pin(inputs.raw[cargo.absolute()]),
            cargo_version=cargo_version,compiler_environment=settings,cargo_configs=configs))

def run(argv,out,label,timeout,env=None,cwd=None):
    started=time.monotonic_ns();row=dict(argv=list(map(str,argv)),timeout_seconds=timeout)
    with (out/(label+".stdout")).open("xb") as stdout,(out/(label+".stderr")).open("xb") as stderr:
        result=subprocess.run(row["argv"],stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                              env=env,cwd=cwd,timeout=timeout)
    row.update(exit_code=result.returncode,elapsed_ns=time.monotonic_ns()-started)
    row.update(stdout=pin((out/(label+".stdout")).read_bytes()),stderr=pin((out/(label+".stderr")).read_bytes()))
    row.update(stdout_path=str((out/(label+".stdout")).absolute()),stderr_path=str((out/(label+".stderr")).absolute()))
    assert result.returncode==0,(label,row,(out/(label+".stderr")).read_text()[-4096:])
    return row

def authority(runtime):
    path=runtime/(PREFIX+"author_helper_process.py")
    author_raw=path.read_bytes()
    spec=importlib.util.spec_from_file_location("helper_original_authority",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    captured={name:(runtime/name).read_bytes() for name in module.REFERENCES}
    assert all(pin(raw)["sha256"]==module.REFERENCES[name] for name,raw in captured.items())
    assert path.read_bytes()==author_raw
    captured[PREFIX+"author_helper_process.py"]=author_raw
    return module,captured

PROBE=r'''
use std::alloc::{GlobalAlloc,Layout,System};
use std::sync::atomic::{AtomicBool,Ordering};
use std::io::{self,Write};
static FAIL:AtomicBool=AtomicBool::new(false);
struct Allocator;
unsafe impl GlobalAlloc for Allocator {
 unsafe fn alloc(&self,l:Layout)->*mut u8 {if FAIL.load(Ordering::Relaxed){std::ptr::null_mut()}else{unsafe{System.alloc(l)}}}
 unsafe fn dealloc(&self,p:*mut u8,l:Layout){unsafe{System.dealloc(p,l)}}
 unsafe fn realloc(&self,p:*mut u8,l:Layout,n:usize)->*mut u8 {if FAIL.load(Ordering::Relaxed){std::ptr::null_mut()}else{unsafe{System.realloc(p,l,n)}}}
}
#[global_allocator]static ALLOC:Allocator=Allocator;
struct Zero;
impl Write for Zero {fn write(&mut self,_:&[u8])->io::Result<usize>{Ok(0)} fn flush(&mut self)->io::Result<()>{Ok(())}}
fn main(){
 let mut v=Vec::<u8>::new();FAIL.store(true,Ordering::Relaxed);
 let e=v.try_reserve_exact(4096).unwrap_err();FAIL.store(false,Ordering::Relaxed);
 println!("{}",io::Error::other(e));
 println!("{}",Zero.write_all(b"x").unwrap_err());
}
'''

def original(args):
    inputs=InputGuard()
    inputs.capture(Path(__file__))
    complete_lock=inputs.capture(args.runtime/"Cargo.lock")
    complete_manifest=inputs.capture(args.runtime/"Cargo.toml")
    author,captured=authority(args.runtime)
    for name,raw in captured.items():inputs.capture(args.runtime/name,pin(raw))
    root=args.output/"oracle";source=root/"src";source.mkdir(parents=True)
    (source/"lib.rs").write_text('#[path="hia_helper_process.rs"]\nmod original;\n')
    for name in ("src/mcp/hia_helper_process.rs","src/mcp/hia_helper_process_tests.rs"):
        (source/Path(name).name).write_bytes(captured[name])
    locked=tomllib.loads(complete_lock.decode())
    packages={row["name"]:row for row in locked["package"] if row["name"] in ("tokio","libc","tempfile")}
    assert len(packages)==3
    config=tomllib.loads(complete_manifest.decode())
    features=config["dependencies"]["tokio"]["features"]
    # The original complete runtime enables time through its dependency union.
    # The isolated original helper retains exactly the API features it calls.
    features=features+([] if "time" in features else ["time"])
    manifest='[package]\nname="hia-helper-original-oracle"\nversion="0.0.0"\nedition="2021"\n[dependencies]\n'
    manifest+='tokio = { version="='+packages['tokio']['version']+'", features='+json.dumps(features)+' }\n'
    for name in ("libc","tempfile"):manifest+=name+' = "='+packages[name]['version']+'"\n'
    manifest+='[profile.dev]\nopt-level=1\ndebug=true\ndebug-assertions=true\noverflow-checks=true\n'
    (root/"Cargo.toml").write_text(manifest);(root/"Cargo.lock").write_bytes(complete_lock)
    oracle_manifest=inputs.capture(root/"Cargo.toml")
    for name in ("lib.rs","hia_helper_process.rs","hia_helper_process_tests.rs"):
        inputs.capture(source/name)
    toolchain=rust_context(args,inputs,author,root);rust=toolchain["rust"]
    build=run([toolchain["cargo"],"test","--manifest-path",root/"Cargo.toml","--offline","--no-run",
        "--message-format=json"],args.output,"original-build",300,env=toolchain["environment"],cwd=root)
    inputs.process(build)
    derived_lock=inputs.capture(root/"Cargo.lock")
    kept=tomllib.loads(derived_lock.decode())
    old={(p["name"],p["version"],p.get("source")):p for p in locked["package"]}
    def dependency(value,rows):
        pieces=value.split();name=pieces[0];version=pieces[1] if len(pieces)>1 and not pieces[1].startswith("(") else None
        matches=[r for r in rows if r["name"]==name and (version is None or r["version"]==version)]
        assert len(matches)==1,(value,matches)
        row=matches[0];return (row["name"],row["version"],row.get("source"),row.get("checksum"))
    pruned=[]
    for row in kept["package"]:
        if row["name"]=="hia-helper-original-oracle":continue
        prior=old[(row["name"],row["version"],row.get("source"))]
        assert {k:v for k,v in prior.items() if k!="dependencies"}=={k:v for k,v in row.items() if k!="dependencies"}
        previous={dependency(d,locked["package"]) for d in prior.get("dependencies",[])}
        current={dependency(d,kept["package"]) for d in row.get("dependencies",[])}
        assert current<=previous
        if previous!=current:pruned.append(dict(package=row["name"],removed=sorted(previous-current)))
    artifacts=[json.loads(line) for line in (args.output/"original-build.stdout").read_text().splitlines()]
    binaries=[Path(row["executable"]) for row in artifacts if row.get("reason")=="compiler-artifact"
              and row.get("profile",{}).get("test") and row.get("executable")]
    assert len(binaries)==1
    executable=inputs.capture(binaries[0])
    tests=run([binaries[0],"--nocapture","--test-threads=1"],args.output,"original-tests",180,cwd=root)
    inputs.process(tests)
    names=re.findall(r"#\[(?:tokio::)?test\]\n(?:async )?fn ([a-z_][a-z_0-9]*)\(",
        captured["src/mcp/hia_helper_process_tests.rs"].decode())
    stdout=(args.output/"original-tests.stdout").read_text()
    assert len(names)==9 and all("original::tests::"+name+" ... ok" in stdout for name in names)
    assert "9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out" in stdout
    probe=args.output/"original-errors.rs";probe.write_text(PROBE)
    inputs.capture(probe)
    probe_build=run([toolchain["rustc"],"--edition=2021","-O",probe,"-o",args.output/"original-errors"],
        args.output,"original-error-build",120,env=toolchain["environment"])
    inputs.process(probe_build);inputs.capture(args.output/"original-errors")
    probe_run=run([args.output/"original-errors"],args.output,"original-errors",30)
    inputs.process(probe_run)
    diagnostics=(args.output/"original-errors.stdout").read_text().splitlines()
    assert diagnostics==[author.MESSAGES[17],author.MESSAGES[8]],diagnostics
    assert all((args.runtime/name).read_bytes()==raw for name,raw in captured.items())
    assert (source/"hia_helper_process.rs").read_bytes()==captured["src/mcp/hia_helper_process.rs"]
    assert (source/"hia_helper_process_tests.rs").read_bytes()==captured["src/mcp/hia_helper_process_tests.rs"]
    inputs.recheck()
    return dict(status="PASS",schema="hepta.runtime.helper-original-qualification.v1",
        source_identities={name:pin(raw) for name,raw in captured.items()},original_full_sources_and_tests_unchanged=True,
        rust_version=rust,actual_rust_toolchain=toolchain["report"],
        standard_sources=author.AUTHORITIES["rust_std"],package_versions=packages,
        runtime_manifest=pin(complete_manifest),runtime_lock=pin(complete_lock),
        oracle_manifest=pin(oracle_manifest),derived_lock=pin(derived_lock),
        retained_dependency_versions_sources_checksums_identical=True,selected_dependency_edges_preserved=True,
        unused_dependency_edges_pruned=pruned,tokio_features=features,build=build,tests=tests,
        executable=pin(executable),case_names=names,original_cases=9,
        allocation_and_write_zero_diagnostics=diagnostics,diagnostic_probe_build=probe_build,
        diagnostic_probe_run=probe_run,qualification_inputs=inputs.identities(),
        absent_qualification_inputs=sorted(map(str,inputs.missing)),
        all_inputs_terminal_reread=True,source_only=False)

class Limits(ctypes.Structure):
    _fields_=[(name,U64) for name in ("stdout_limit","stderr_present","stderr_limit","timeout_seconds","timeout_nanos")]
class View(ctypes.Structure):
    _fields_=[("header",PTR),("header_bytes",U64),("stdout_bytes",PTR),("stdout_size",U64),("stderr_bytes",PTR),("stderr_size",U64)]
class Snapshot(ctypes.Structure):
    _fields_=[(name,U64) for name in ("accepting","active","uncertain","next_identity")]
class Effect(ctypes.Structure):
    _fields_=[("kind",U64),("sequence",U64),("arg",U64*6),("error",U64),("value",U64*3),("work",PTR),("work_bytes",U64)]
OBSERVER=ctypes.CFUNCTYPE(ctypes.c_int,PTR,ctypes.POINTER(Effect))

class Native:
    def __init__(self,args):
        self.inputs=NativeInputs(args)
        self.images=self.inputs.load()
        self.construction=self.inputs.construction
        construction=self.inputs.metadata
        self.sources=self.inputs.sources
        item=construction["libraries"][args.carrier]
        path=args.build/item["path"];assert pin(path.read_bytes())==item["identity"]
        self.library_identity=item["identity"];self.lib=ctypes.CDLL(str(path))
        self.inputs.recheck()
        functions=(PTR*4)(*(self.images[name]._address for name in ("owner","registry","shutdown","diagnostic")))
        self.functions=functions
        self.lib.runtime_helper_registry_new.argtypes=[PTR];self.lib.runtime_helper_registry_new.restype=PTR
        for name,types in (("registry_free",[PTR]),("snapshot",[PTR,PTR]),("freeze",[PTR]),
            ("start",[PTR,ctypes.c_int,PTR,U64,PTR,PTR,PTR]),("poll",[PTR,PTR]),
            ("result",[PTR,PTR,U64,PTR]),("cancel",[PTR]),("drop",[PTR]),("shutdown",[PTR,PTR,U64,PTR])):
            f=getattr(self.lib,"runtime_helper_"+name);f.argtypes=types;f.restype=ctypes.c_uint32
        self.observer=None
        self.observers={}
        if args.carrier=="observed":
            self.lib.runtime_helper_observe.argtypes=[PTR,OBSERVER,PTR];self.lib.runtime_helper_observe.restype=ctypes.c_uint32
    def registry(self):
        owner=self.lib.runtime_helper_registry_new(ctypes.addressof(self.functions));assert owner;return owner
    def snapshot(self,owner):
        result=Snapshot();assert self.lib.runtime_helper_snapshot(owner,ctypes.byref(result))==0
        return {name:getattr(result,name) for name,_ in result._fields_}
    def start(self,owner,image,frame,limit):
        data=ctypes.create_string_buffer(frame,max(1,len(frame)))
        request=PTR();view=View()
        code=self.lib.runtime_helper_start(owner,image,ctypes.addressof(data),len(frame),ctypes.byref(limit),ctypes.byref(request),ctypes.byref(view))
        assert code in (0,64) and request.value,(hex(code),request.value)
        ctypes.memset(ctypes.addressof(data),0xA5,len(data))
        return request.value,code
    def poll(self,request):
        view=View();code=self.lib.runtime_helper_poll(request,ctypes.byref(view))
        assert code in (64,WAIT),(hex(code),request)
        if code==WAIT:
            assert not view.header and not view.header_bytes;return None
        raw=ctypes.string_at(view.header,view.header_bytes)
        assert raw[:8]==b"PHPRS001" and len(raw)==64+word(raw,48)
        out=ctypes.string_at(view.stdout_bytes,view.stdout_size) if view.stdout_size else b""
        err=ctypes.string_at(view.stderr_bytes,view.stderr_size) if view.stderr_size else b""
        return dict(kind=word(raw,8),errno=word(raw,16),status=word(raw,24),
            message=raw[64:].decode(),stdout=out,stderr=err,confirmed=word(raw,56),raw=raw+out+err)
    def complete(self,request):
        end=time.monotonic()+8
        while time.monotonic()<end:
            result=self.poll(request)
            if result is not None:return result
            time.sleep(.001)
        raise AssertionError("original helper owner did not return within operation plus cleanup bounds")
    def delivery(self,request,result):
        raw=result["raw"]
        for size in (0,31,63,len(raw)-1):
            output=ctypes.create_string_buffer(max(1,size));used=U64(99)
            ctypes.memset(ctypes.addressof(output),0xA5,len(output))
            assert self.lib.runtime_helper_result(request,ctypes.addressof(output),size,ctypes.byref(used))==SHORT
            assert used.value==0 and output.raw==b"\xa5"*len(output)
        output=ctypes.create_string_buffer(len(raw)+17);used=U64()
        ctypes.memset(ctypes.addressof(output),0xA5,len(output))
        assert self.lib.runtime_helper_result(request,ctypes.addressof(output),len(output),ctypes.byref(used))==64
        assert used.value==len(raw) and output.raw==raw+b"\xa5"*17
        assert self.poll(request)["raw"]==raw
    def shutdown(self,owner,uncertain=False):
        output=ctypes.create_string_buffer(1024);used=U64()
        assert self.lib.runtime_helper_shutdown(owner,ctypes.addressof(output),len(output),ctypes.byref(used))==64
        raw=output.raw[:used.value];assert raw[:8]==b"PHPRS001"
        assert word(raw,8)==(2 if uncertain else 0),raw
        if uncertain:assert raw[64:]==b"HIA helper original-child custody was lost"
        return raw
    def drop(self,request):assert self.lib.runtime_helper_drop(request)==0
    def free(self,owner):assert self.lib.runtime_helper_registry_free(owner)==0
    def observe(self,owner,callback):
        errors=[];events=[]
        @OBSERVER
        def observer(_context,ptr):
            event=ptr.contents
            try:
                work=ctypes.string_at(event.work,event.work_bytes)
                row=dict(kind=event.kind,sequence=event.sequence,args=list(event.arg),
                    state=work[:8].decode(),phase=word(work,8),pid=word(work,104),deadline=[word(work,112),word(work,120)])
                events.append(row)
                return callback(event,row,work) if callback else 0
            except BaseException:
                errors.append(traceback.format_exc());return -1
        self.observers[owner]=observer
        assert self.lib.runtime_helper_observe(owner,observer,None)==0
        return events,errors

def limit(stdout,stderr=0,seconds=2,nanos=0):
    return Limits(stdout,0 if stderr is None else 1,stderr or 0,seconds,nanos)

def sealed(raw,name="hia-real-elf-test"):
    fd=os.memfd_create(name,os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        at=0
        while at<len(raw):at+=os.write(fd,raw[at:])
        os.fchmod(fd,0o500);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,15);os.lseek(fd,0,os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd);raise

class Fixture:
    inputs=None
    evidence=None
    def __init__(self,root,label,body,template):
        assert self.inputs is not None and self.evidence is not None
        self.root=root/label;self.root.mkdir();self.pid=self.root/"actual.pid"
        self.label=label;self.seen_pid=None
        self.path=self.root/"helper.elf"
        raw=template.replace("{body}",body).replace("{bytes}",",".join(str(c) for c in os.fsencode(self.pid)))
        source=self.root/"helper.S";source.write_text(raw);obj=self.root/"helper.o"
        self.assembly=pin(raw.encode())
        self.inputs.capture(source,self.assembly)
        assembled=run(["as","--64","-o",obj,source],self.root,"as",30)
        self.inputs.process(assembled);object_bytes=self.inputs.capture(obj)
        linked=run(["ld","-nostdlib","-static","-o",self.path,obj],self.root,"ld",30)
        self.inputs.process(linked)
        self.original_image=self.path.read_bytes()
        admitted=self.root/"admitted-image.bin";admitted.write_bytes(self.original_image)
        self.inputs.capture(admitted,pin(self.original_image))
        self.image=sealed(self.original_image)
        self.receipt=dict(label=label,source=self.assembly,object=pin(object_bytes),
            executed_image=pin(self.original_image),image_copy=str(admitted),
            as_process=assembled,ld_process=linked)
        self.evidence.append(self.receipt)
    def close(self):
        assert os.fstat(self.image).st_size==len(self.original_image)
        assert os.pread(self.image,len(self.original_image)+1,0)==self.original_image
        assert fcntl.fcntl(self.image,fcntl.F_GET_SEALS)&15==15
        expected=b"replaced installation path, not an ELF" if self.label=="retained-install-image" else self.original_image
        self.inputs.capture(self.path,pin(expected))
        self.receipt["installed_path_final"]=pin(expected)
        self.receipt["sealed_descriptor_terminal_identical"]=True
        if self.pid.exists():
            raw=self.inputs.capture(self.pid)
            assert len(raw)==8 and (self.seen_pid is None or raw==self.seen_pid)
            self.receipt["actual_pid"]=dict(path=str(self.pid),identity=pin(raw),pid=word(raw,0))
        else:
            self.inputs.absent(self.pid);self.receipt["actual_pid"]=dict(path=str(self.pid),absent=True)
        os.close(self.image)
    def observed_pid(self):
        end=time.monotonic()+3
        while time.monotonic()<end:
            try:
                raw=self.pid.read_bytes()
                if len(raw)==8:self.seen_pid=raw;return word(raw,0)
            except FileNotFoundError:pass
            time.sleep(.005)
        raise AssertionError("native child never published its real PID")

def reaped(pid):
    try:os.waitpid(pid,os.WNOHANG)
    except ChildProcessError:pass
    else:raise AssertionError("original native child was not reaped")
    assert not Path("/proc/"+str(pid)).exists(),pid

def record_result(value):
    return {key:(pin(raw)|({"hex":raw.hex()} if len(raw)<=4096 else {}) if isinstance(raw,bytes) else raw) for key,raw in value.items()}

def raw_controls(native):
    Guarded=native.inputs.scope["Guarded"];native_call=native.inputs.scope["native_call"]
    controls=[]
    request=b"PHPRQ001"+pack(0,0,0,0,0,1,0,0,0,0,0)
    assert len(request)==96
    image=native.images["owner"]
    for where,output_size,work_size in (("output",127,12288),("workspace",128,12287)):
        with Guarded(output_size) as out,Guarded(work_size) as work:
            ctypes.memset(out.address,0xA5,out.size);ctypes.memset(work.address,0,work.size)
            assert native_call(image,request,out,work)==SHORT
            assert out.read(out.size)==b"\xa5"*out.size and work.read(work.size)==b"\0"*work.size
            controls.append(dict(name="owner-short-"+where,code=SHORT))
    with Guarded(128) as out,Guarded(12288) as work:
        for label,at,value in (("magic",0,0),("frame-length",16,1),("stderr-tag",32,2),
            ("nanoseconds",56,10**9),("reserved",88,1)):
            bad=bytearray(request);struct.pack_into("<Q",bad,at,value)
            ctypes.memset(out.address,0xA5,out.size);ctypes.memset(work.address,0,work.size)
            assert native_call(image,bytes(bad),out,work)==INVALID
            assert out.read(out.size)==b"\xa5"*out.size and work.read(work.size)==b"\0"*work.size
            controls.append(dict(name="owner-invalid-"+label,code=INVALID))
        ctypes.memset(work.address,0,work.size)
        assert native_call(image,request,out,work)==128
        answer=out.read(128);assert answer[:8]==b"PHPEF001" and word(answer,8)==1
        baseline=work.read(work.size)
        ack=b"PHPAK001"+pack(word(answer,16),1,0,123,456,0,0)
        for label,at,value in (("magic",0,0),("sequence",8,999),("effect",16,2),("errno",24,4096),("reserved",56,1)):
            ctypes.memmove(work.address,baseline,len(baseline));bad=bytearray(ack);struct.pack_into("<Q",bad,at,value)
            ctypes.memmove(work.address+1024,bytes(bad),len(bad));before=work.read(work.size)
            ctypes.memset(out.address,0xA5,out.size)
            assert native_call(image,request,out,work)==INVALID
            assert work.read(work.size)==before and out.read(out.size)==b"\xa5"*out.size
            controls.append(dict(name="owner-ack-"+label,code=INVALID))
        ctypes.memmove(work.address,baseline,len(baseline));ctypes.memmove(work.address+1024,ack,len(ack))
        assert native_call(image,request,out,work)==128
        assert word(out.read(128),8)==2
        assert word(work.read(work.size),112)==124 and word(work.read(work.size),120)==456
        controls.append(dict(name="single-absolute-deadline-before-clone",seconds=124,nanoseconds=456))
    registry=native.images["registry"]
    with ExitStack() as stack:
        out=stack.enter_context(Guarded(64));work=stack.enter_context(Guarded(64));ctypes.memset(work.address,0,work.size)
        def operation(kind,ident=0,uncertain=0):
            nonlocal work
            wire=b"PHGRQ001"+pack(kind,ident,uncertain,0)
            while True:
                code=native_call(registry,wire,out,work)
                if code!=0xffffffd0:return code,out.read(64)
                reply=out.read(64);assert reply[:8]==b"PHGRG001";need=word(reply,8)
                old=work.read(work.size);work=stack.enter_context(Guarded(need));ctypes.memset(work.address,0,work.size)
                ctypes.memmove(work.address,old,len(old))
        for i in range(1,17):
            code,reply=operation(0);assert code==64 and word(reply,16)==i and word(reply,32)==i
        assert work.size>=192
        for i in range(1,17):
            code,reply=operation(1,i,int(i==8));assert code==64 and word(reply,32)==16-i
        code,reply=operation(3);assert code==64 and word(reply,40)==1 and word(reply,48)==16
        assert operation(1,8)[0]==INVALID
        code,reply=operation(2);assert code==64 and word(reply,24)==0
        code,reply=operation(0);assert code==64 and word(reply,8)==1 and word(reply,48)==16
        controls.append(dict(name="registry-sixteen-id-growth-finish-sticky-uncertainty-freeze",ids=16,workspace=work.size))
    diagnostic=native.images["diagnostic"]
    shutdown=native.images["shutdown"]
    shutdown_wire=b"PHSDQ001"+bytes(56)
    for name,wire in (("magic",bytes(64)),("length",shutdown_wire[:-1]),
        ("reserved",shutdown_wire[:8]+pack(1)+shutdown_wire[16:])):
        with Guarded(128) as out,Guarded(12288) as work:
            ctypes.memset(out.address,0xA5,out.size);ctypes.memset(work.address,0,work.size)
            assert native_call(shutdown,wire,out,work)==INVALID
            assert out.read(out.size)==b"\xa5"*out.size and work.read(work.size)==b"\0"*work.size
            controls.append(dict(name="shutdown-invalid-"+name,code=INVALID))
    wire=b"PHERQ001"+pack(4,0,6,1,0,0,0,0,0)
    with Guarded(768) as out,Guarded(1024) as work:
        code=native_call(diagnostic,wire,out,work);reply=out.read(code)
        expected=b"HIA helper deadline expired; cleanup incomplete, original HIA helper owner retained"
        assert code==64+len(expected) and reply[64:]==expected and word(reply,8)==2
        with Guarded(code-1) as short:
            ctypes.memset(short.address,0xA5,short.size)
            assert native_call(diagnostic,wire,short,work)==SHORT and short.read(short.size)==b"\xa5"*short.size
        controls.append(dict(name="cleanup-result-short-retains-no-prefix",required=code))
    return controls

def native(args):
    author,captured=authority(args.runtime);native=Native(args)
    assert all(native.sources[name]==pin(raw) for name,raw in captured.items())
    Fixture.inputs=InputGuard();Fixture.evidence=[]
    tests=captured["src/mcp/hia_helper_process_tests.rs"].decode()
    template=re.search(r'let source = format!\(\s*r#"(.*?)"#\s*\);',tests,re.S).group(1)
    echo=re.search(r'const ECHO: &str = r#"(.*?)"#;',tests,re.S).group(1)
    hang=json.loads(re.search(r'const HANG: &str = ("(?:[^"\\]|\\.)*");',tests).group(1))
    rows=[];before=set(os.listdir("/proc/self/fd"))
    def execute(label,body,frame,bounds,expected,replace=False,unsealed=False):
        fixture=Fixture(args.output,label,body,template);owner=native.registry();request=None
        start=time.monotonic();image=fixture.image;unsealed_fd=None
        try:
            if replace:fixture.path.write_bytes(b"replaced installation path, not an ELF")
            if unsealed:unsealed_fd=os.open(fixture.path,os.O_RDONLY);image=unsealed_fd
            request,start_code=native.start(owner,image,frame,bounds)
            result=native.complete(request);elapsed=time.monotonic()-start
            expected(result,elapsed)
            native.delivery(request,result)
            if unsealed:assert not fixture.pid.exists();pid=None
            else:pid=fixture.observed_pid();reaped(pid)
            native.shutdown(owner)
            rows.append(dict(name=label,assembly=fixture.assembly,pid=pid,start_code=start_code,
                elapsed_seconds=elapsed,result=record_result(result),snapshot=native.snapshot(owner)))
        finally:
            if request:native.drop(request)
            native.shutdown(owner);native.free(owner);fixture.close()
            if unsealed_fd is not None:os.close(unsealed_fd)
    def success(data):
        def check(r,elapsed):
            assert r["kind"]==0 and r["status"]==17<<8 and r["stdout"]==data and not r["stderr"]
            assert r["confirmed"]==1
        return check
    def error(kind,message):
        def check(r,elapsed):
            assert r["kind"]==kind and r["message"]==message and not r["stdout"] and not r["stderr"]
            assert r["confirmed"]==1
        return check
    # The exact original previous-cursor negative control uses the unmodified
    # physical ELF before the HIA owner sees the sealed descriptor.
    fixture=Fixture(args.output,"old-eof",echo,template)
    old=sealed(b"actual\0native\xffinput\n","hia-old-offset-control");os.lseek(old,0,os.SEEK_END)
    negative=subprocess.run([fixture.path],stdin=old,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
    for stream in ("stdout","stderr"):
        path=fixture.root/("original-offset."+stream);path.write_bytes(getattr(negative,stream))
        Fixture.inputs.capture(path,pin(getattr(negative,stream)))
    fixture.receipt["original_offset_process"]=dict(argv=[str(fixture.path)],timeout_seconds=5,
        exit_code=negative.returncode,stdout=pin(negative.stdout),stderr=pin(negative.stderr))
    assert negative.returncode==17 and negative.stdout==b""
    reaped(fixture.observed_pid());os.close(old);fixture.close()
    rows.append(dict(name="old-eof-negative-control",status=negative.returncode,stdout=pin(negative.stdout)))
    data=b"actual\0native\xffinput\n"
    execute("exact-binary-input",echo,data,limit(len(data)),success(data))
    execute("exact-output-bound",echo,b"x"*31,limit(31),success(b"x"*31))
    execute("one-over-output-bound",echo,b"x"*32,limit(31),error(2,author.MESSAGES[10]))
    for descriptor in (1,2):
        body=f"again:\n mov edi,{descriptor}\n lea rsi,[rip+buffer]\n mov edx,4096\n mov eax,1\n syscall\n jmp again\n"
        def bounded(r,elapsed):
            error(2,author.MESSAGES[10])(r,elapsed);assert elapsed<2
        execute("endless-"+str(descriptor),body,b"",limit(127),bounded)
    for label,prefix in (("open",""),("closed","mov edi,1\nmov eax,3\nsyscall\nmov edi,2\nmov eax,3\nsyscall\n")):
        execute("timeout-"+label,prefix+hang,b"",limit(32,seconds=0,nanos=80000000),error(4,author.MESSAGES[6]))
    execute("retained-install-image",echo,b"retained original",limit(64),success(b"retained original"),replace=True)
    execute("unsealed-refusal",echo,b"",limit(64),error(2,author.MESSAGES[7]),unsealed=True)
    # Drop delivery before shutdown: the actual native owner remains independent
    # of the caller and continues to hold the original child and registry entry.
    for label,drain in (("cancelled-caller",True),("dropped-caller-scope",False)):
        fixture=Fixture(args.output,label,hang,template);owner=native.registry()
        request,_=native.start(owner,fixture.image,b"",limit(32));pid=fixture.observed_pid()
        native.drop(request)
        if drain:native.shutdown(owner)
        else:
            end=time.monotonic()+3
            while native.snapshot(owner)["active"]:
                assert time.monotonic()<end,"actual native helper owner was abandoned"
                time.sleep(.005)
            assert native.snapshot(owner)["uncertain"]==0
            native.shutdown(owner)
        reaped(pid)
        after,start_code=native.start(owner,fixture.image,b"",limit(32))
        assert start_code==64
        result=native.complete(after);error(2,author.MESSAGES[3])(result,0)
        native.drop(after)
        rows.append(dict(name=label,pid=pid,snapshot=native.snapshot(owner),post_freeze_result=record_result(result)))
        native.free(owner);fixture.close()
    # None discards stderr while Some(0) rejects a single stderr byte.
    stderr_then_echo="mov edi,2\n lea rsi,[rip+buffer]\n mov edx,1\n mov eax,1\n syscall\n"+echo
    execute("stderr-none",stderr_then_echo,b"pass",limit(4,stderr=None),success(b"pass"))
    execute("stderr-zero",stderr_then_echo,b"pass",limit(4,stderr=0),error(2,author.MESSAGES[10]))
    execute("empty-output-zero-bound",echo,b"",limit(0),success(b""))
    maximum=b"\x00\xff\x01\x80"*(2<<20)
    execute("maximum-frame-and-capture",echo,maximum,limit((8<<20)+8,seconds=5),success(maximum))
    stderr_exact="mov r12d,16\nrepeat:\n mov edi,2\n lea rsi,[rip+buffer]\n mov edx,4096\n mov eax,1\n syscall\n dec r12d\n jnz repeat\n mov edi,17\n mov eax,60\n syscall\n"
    def stderr_max(r,elapsed):
        assert r["kind"]==0 and r["status"]==17<<8 and r["stdout"]==b"" and r["stderr"]==b"\0"*65536
    execute("maximum-stderr",stderr_exact,b"",limit(0,stderr=65536),stderr_max)
    for label,frame,bounds in (("frame-too-large",b"x"*((8<<20)+1),limit(0)),
        ("stdout-too-large",b"",limit((8<<20)+9)),("stderr-too-large",b"",limit(0,stderr=65537)),
        ("zero-timeout",b"",limit(0,seconds=0))):
        fixture=Fixture(args.output,label,echo,template);owner=native.registry()
        request,code=native.start(owner,fixture.image,frame,bounds);assert code==64
        result=native.complete(request);error(2,author.MESSAGES[1])(result,0);native.delivery(request,result)
        assert not fixture.pid.exists() and native.snapshot(owner)==dict(accepting=1,active=0,uncertain=0,next_identity=0)
        rows.append(dict(name=label,result=record_result(result),admitted=False,spawned=False))
        native.drop(request);native.shutdown(owner);native.free(owner);fixture.close()
    fixtures=[Fixture(args.output,"many-"+str(i),hang,template) for i in range(16)]
    owner=native.registry();requests=[]
    for fixture in fixtures:
        request,code=native.start(owner,fixture.image,b"",limit(32,seconds=5));assert code==0;requests.append(request)
    pids=[fixture.observed_pid() for fixture in fixtures]
    assert len(set(pids))==16 and native.snapshot(owner)["active"]==16
    for i in (0,4,8,12):native.drop(requests[i]);requests[i]=None
    assert native.lib.runtime_helper_freeze(owner)==0
    native.shutdown(owner)
    for pid in pids:reaped(pid)
    snapshot=native.snapshot(owner);assert snapshot==dict(accepting=0,active=0,uncertain=0,next_identity=16)
    rows.append(dict(name="sixteen-real-owner-threads-four-caller-drops",pids=pids,snapshot=snapshot))
    for request in requests:
        if request:native.drop(request)
    native.free(owner)
    for fixture in fixtures:fixture.close()
    observed=[]
    if args.carrier=="observed":
        # Fixed Rust File::set_permissions and File::open_c use cvt_r. The
        # other preparation operations below use cvt/raw calls and must retain
        # their distinct non-retrying behavior. These effects are intercepted
        # before the real syscall, so a retried successful call acts once.
        fixture=Fixture(args.output,"mode-null-EINTR",echo,template);owner=native.registry()
        interrupted={author.EFFECTS["MODE"]:0,author.EFFECTS["NULL"]:0}
        def retry_prepare(event,row,work):
            if event.kind in interrupted:
                interrupted[event.kind]+=1
                if interrupted[event.kind]==1:
                    event.error=4;return 1
            return 0
        trace,errors=native.observe(owner,retry_prepare)
        request,code=native.start(owner,fixture.image,b"same original deadline",limit(32,stderr=None))
        assert code==0
        result=native.complete(request);success(b"same original deadline")(result,0)
        native.delivery(request,result);native.shutdown(owner);reaped(fixture.observed_pid())
        assert set(interrupted.values())=={2} and not errors
        deadlines={tuple(row["deadline"]) for row in trace if row["state"]=="PHPRW001" and row["deadline"]!=[0,0]}
        assert len(deadlines)==1
        observed.append(dict(name="mode-and-null-EINTR-retry-original-deadline",effects=interrupted,
            trace=trace,result=record_result(result)))
        native.drop(request);native.free(owner);fixture.close()
        for label,kind,command in (("dup",author.EFFECTS["DUPFD"],None),
            ("get-seals",author.EFFECTS["FCNTL"],1034),("add-seals",author.EFFECTS["FCNTL"],1033),
            ("seek",author.EFFECTS["LSEEK"],None),("pipe",author.EFFECTS["PIPE"],None)):
            fixture=Fixture(args.output,label+"-EINTR-no-retry",echo,template);owner=native.registry();interrupted=[]
            def no_retry_prepare(event,row,work):
                if event.kind==kind and (command is None or event.arg[1]==command):
                    interrupted.append(row);event.error=4;return 1
                return 0
            trace,errors=native.observe(owner,no_retry_prepare)
            request,code=native.start(owner,fixture.image,b"untouched",limit(32))
            assert code==(64 if label=="dup" else 0)
            result=native.complete(request)
            if label=="get-seals":error(2,author.MESSAGES[7])(result,0)
            else:
                assert result["kind"]==1 and result["errno"]==4 and result["confirmed"]==1
                assert not result["stdout"] and not result["stderr"]
            native.delivery(request,result);native.shutdown(owner)
            assert len(interrupted)==1 and not errors and not fixture.pid.exists()
            assert not any(row["kind"]==author.EFFECTS["FORK"] for row in trace)
            snapshot=native.snapshot(owner)
            assert snapshot==dict(accepting=0,active=0,uncertain=0,next_identity=0 if label=="dup" else 1)
            observed.append(dict(name=label+"-EINTR-no-retry-no-child",trace=trace,
                result=record_result(result),snapshot=snapshot))
            native.drop(request);native.free(owner);fixture.close()
        # Transient readiness errors do not consume a byte, reserve a buffer or
        # establish a different absolute operation deadline.
        fixture=Fixture(args.output,"transient-read-errors",echo,template);owner=native.registry()
        pending=[4,11]
        def transient(event,row,work):
            if event.kind==author.EFFECTS["READ"] and pending:
                event.error=pending.pop(0);return 1
            return 0
        trace,errors=native.observe(owner,transient)
        request,_=native.start(owner,fixture.image,b"unchanged bytes",limit(32))
        result=native.complete(request);success(b"unchanged bytes")(result,0)
        native.shutdown(owner);reaped(fixture.observed_pid());assert not pending and not errors
        deadlines={tuple(row["deadline"]) for row in trace if row["state"]=="PHPRW001" and row["deadline"]!=[0,0]}
        assert len(deadlines)==1
        observed.append(dict(name="read-EINTR-EAGAIN-and-original-deadline",trace=trace,result=record_result(result)))
        native.drop(request);native.free(owner);fixture.close()
        # An actual successful fork/exec reaches the original fallible reserve.
        fixture=Fixture(args.output,"allocation-failure",echo,template);owner=native.registry();failed=[]
        def allocation(event,row,work):
            if event.kind==author.EFFECTS["RESERVE"] and not failed:
                failed.append(row);event.error=12;return 1
            return 0
        trace,errors=native.observe(owner,allocation)
        request,_=native.start(owner,fixture.image,b"x",limit(1));result=native.complete(request)
        error(2,author.MESSAGES[17])(result,0);native.shutdown(owner);reaped(fixture.observed_pid())
        assert len(failed)==1 and not errors
        observed.append(dict(name="reserve-failure-retains-original-group-and-reaps",trace=trace,result=record_result(result)))
        native.drop(request);native.free(owner);fixture.close()
        # Reap this same real child from outside its native owner immediately
        # before the actual WNOWAIT syscall. No numeric signal may follow it.
        fixture=Fixture(args.output,"foreign-reap",echo,template);owner=native.registry();foreign=[]
        def steal(event,row,work):
            if event.kind==author.EFFECTS["WAITID"] and not foreign:
                pid=word(work,104);waited,status=os.waitpid(pid,0);assert waited==pid
                foreign.append(dict(pid=pid,status=status,sequence=event.sequence))
            return 0
        trace,errors=native.observe(owner,steal)
        request,_=native.start(owner,fixture.image,b"",limit(0));result=native.complete(request)
        assert result["kind"]==2 and result["message"]==author.MESSAGES[12] and result["confirmed"]==0
        native.shutdown(owner,uncertain=True);assert foreign and not errors
        assert not any(row["kind"]==author.EFFECTS["KILL"] for row in trace)
        reaped(foreign[0]["pid"])
        observed.append(dict(name="actual-foreign-reap-no-numeric-signal",foreign=foreign,trace=trace,
            result=record_result(result),snapshot=native.snapshot(owner)))
        native.drop(request);native.free(owner);fixture.close()
        # Delay only the actual owner's final wait acknowledgement. The child
        # remains its unreaped original zombie, not a substituted numeric PID.
        # The fixed three-second reply and shutdown limits both remain intact.
        fixture=Fixture(args.output,"retained-cleanup",hang,template);owner=native.registry()
        hold=[True];held=[]
        def delay_wait(event,row,work):
            if event.kind==author.EFFECTS["WAITPID"] and event.arg[1]==1 and hold[0]:
                pid=word(work,104)
                state=os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                held.append(dict(pid=pid,sequence=event.sequence,exit_observed=state is not None))
                return 1
            return 0
        trace,errors=native.observe(owner,delay_wait)
        request,_=native.start(owner,fixture.image,b"",limit(32,seconds=0,nanos=80000000));pid=fixture.observed_pid()
        result=native.complete(request)
        assert result["kind"]==2 and result["message"]==author.MESSAGES[6]+author.MESSAGES[13]
        assert native.snapshot(owner)["active"]==1 and native.lib.runtime_helper_registry_free(owner)==WAIT
        output=ctypes.create_string_buffer(1024);used=U64()
        started=time.monotonic()
        assert native.lib.runtime_helper_shutdown(owner,ctypes.addressof(output),len(output),ctypes.byref(used))==64
        shutdown=output.raw[:used.value]
        assert word(shutdown,8)==2 and shutdown[64:]==author.MESSAGES[15].encode()
        assert time.monotonic()-started>=3 and native.snapshot(owner)["active"]==1
        assert held and any(row["exit_observed"] for row in held) and not errors
        hold[0]=False
        native.shutdown(owner);reaped(pid)
        assert native.snapshot(owner)["uncertain"]==0 and native.poll(request)["raw"]==result["raw"]
        observed.append(dict(name="cleanup-reply-does-not-retire-original-owner",pid=pid,
            held_waits=held,trace=trace,retained_reply=record_result(result),shutdown_reply=pin(shutdown),
            final_snapshot=native.snapshot(owner)))
        native.drop(request);native.free(owner);fixture.close()
    controls=raw_controls(native)
    assert set(os.listdir("/proc/self/fd"))==before
    native.inputs.recheck()
    Fixture.inputs.recheck()
    return dict(status="PASS",schema="hepta.runtime.helper-native-qualification.v1",carrier=args.carrier,
        cases=rows,case_count=len(rows),observed_cases=observed,observed_case_count=len(observed),
        raw_controls=controls,raw_control_count=len(controls),library_identity=native.library_identity,
        construction=pin(native.construction),original_source_identities={n:pin(r) for n,r in captured.items()},
        complete_native_admission=native.inputs.report(),all_inputs_terminal_reread=True,
        fixture_evidence=Fixture.evidence,fixture_inputs=Fixture.inputs.identities(),
        fixture_absent_paths=sorted(map(str,Fixture.inputs.missing)),
        actual_sealed_elf=True,actual_os_thread=True,actual_original_children_reaped=True,
        physical_file_descriptors_restored=True,public_route_qualified=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode",choices=("original","native"),required=True)
    for name in ("runtime","output"):parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--build",type=Path)
    parser.add_argument("--carrier",choices=("production","observed"),default="production")
    args=parser.parse_args();args.runtime=args.runtime.resolve(strict=True)
    assert Path(__file__).read_bytes()==(args.runtime/(TEST_PREFIX+"qualify_helper_process.py")).read_bytes()
    if args.build:args.build=args.build.resolve(strict=True)
    args.output=args.output.absolute();args.output.mkdir()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    sys.path.insert(0,str(args.runtime/"tests/hia_native/public_process_observation"))
    try:
        qualifier=Path(__file__).read_bytes()
        result=original(args) if args.mode=="original" else native(args)
        assert Path(__file__).read_bytes()==qualifier
        result["qualification_source"]=pin(qualifier)
        write(args.output/"RESULT.json",result)
        print(json.dumps(dict(status="PASS",mode=args.mode,cases=result.get("original_cases",result.get("case_count")))),flush=True)
    except BaseException as error:
        write(args.output/"FAILURE.json",dict(status="FAIL",type=type(error).__name__,message=str(error),traceback=traceback.format_exc()))
        raise
if __name__=="__main__":main()
