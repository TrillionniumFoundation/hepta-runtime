#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact original Rust decoding/wire methods and fixed std deadline arithmetic."""
import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import tomllib
from types import SimpleNamespace

import preflight_native_support as support

P,T=support.P,support.T
RUST_COMMIT="59807616e1fa2540724bfbac14d7976d7e4a3860"
EXEC_AUTHORITY="208a04a56fcf25e15fbcc12753613f337b806dae6e56569fd38e2399e6436544"
SSH="4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063"
NATIVE="7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56"
DIRECT="3f37ddf55a1b0d643639b630817c1fdba16d1c68dc65d2822a77f09ab1ab93f3"
TIME={"std/src/sys/time/unix.rs":{"bytes":4999,"sha256":"2250ca181d117737d32734c50156a7a9e74852251a17bf70b2a002b8d6fbac43"},
    "std/src/sys/pal/unix/time.rs":{"bytes":8107,"sha256":"4f48c25a49fedfba0ac1c33bbe10374c7e31ea0282cb98ef1cc2b9ae52cc345d"}}

TEMPLATE=r'''
use std::io::{self,Read,Write};
use std::os::unix::process::ExitStatusExt;
use std::time::Duration;
use anyhow::{anyhow,bail,Context,Result};
use serde::de::DeserializeOwned;
use serde_json::Value;
struct HostConfig { ssh_target: String }
__DECODE__
mod original_wire {
 use std::sync::Arc;
 use anyhow::{Context,Result};
 __NATIVE_STRUCT__
 impl NativeJobInput {
 __WIRE__
 }
 pub fn invoke(header:&[u8],image:&[u8],payload:&[u8])->Vec<u8>{
  let input=NativeJobInput{header:header.try_into().unwrap(),image:Arc::from(image),payload:payload.to_vec()};
  input.wire().unwrap()
 }
}
// A valid u32 nanosecond backing permits execution of the entire original
// checked_add_duration method. This does not replace or execute Instant::now.
#[derive(Clone,Copy)] struct Nanoseconds(u32);
impl Nanoseconds {
 const unsafe fn new_unchecked(value:u32)->Self { Self(value) }
 fn as_inner(&self)->u32{self.0}
}
const NSEC_PER_SEC:u64=1_000_000_000;
__TIMESPEC__
impl Timespec {
 __UNCHECKED__
 __ADD__
}
fn word(raw:&[u8],at:usize)->u64{u64::from_le_bytes(raw[at..at+8].try_into().unwrap())}
fn numbers(out:&mut Vec<u8>,values:&[u64]){for value in values{out.extend_from_slice(&value.to_le_bytes());}}
fn response(status:u64,bytes:&[u8])->Vec<u8>{
 let mut out=b"PJOOR001".to_vec();numbers(&mut out,&[status,0,bytes.len() as u64]);out.extend_from_slice(bytes);out
}
fn main(){
 let mut input=Vec::new();io::stdin().read_to_end(&mut input).unwrap();
 let output=match &input[..8] {
  b"PJRORQ01"=>{
   let target=word(&input,8) as usize;let raw_status=word(&input,16) as i32;
   let stdout=word(&input,24) as usize;let stderr=word(&input,32) as usize;
   assert_eq!(word(&input,40),0);assert_eq!(input.len(),48+target+stdout+stderr);
   let host=HostConfig{ssh_target:String::from_utf8(input[48..48+target].to_vec()).unwrap()};
   let result=std::process::Output{status:std::process::ExitStatus::from_raw(raw_status),
    stdout:input[48+target..48+target+stdout].to_vec(),stderr:input[48+target+stdout..].to_vec()};
   match decode_remote_json::<Value>(&host,result){
    Ok(value)=>response(0,&serde_json::to_vec(&value).unwrap()),Err(error)=>response(1,error.to_string().as_bytes())}
  },
  b"PJTMRQ01"=>{
   assert_eq!(input.len(),32);let seconds=word(&input,8);let nanos=word(&input,16);
   assert!(seconds<=i64::MAX as u64 && nanos<1_000_000_000);
   let now=unsafe{Timespec::new_unchecked(seconds as i64,nanos as i64)};
   let mut out=b"PJTMRS01".to_vec();
   match now.checked_add_duration(&Duration::from_secs(word(&input,24))){
    None=>numbers(&mut out,&[1,0,0]),Some(end)=>{
     let ns=(end.tv_sec as u128)*1_000_000_000+(end.tv_nsec.as_inner() as u128);
     numbers(&mut out,&[0,ns as u64,(ns>>64) as u64]);
    }};out
  },
  b"PJWIRQ01"=>{
   let header=word(&input,8) as usize;let image=word(&input,16) as usize;let payload=word(&input,24) as usize;
   assert_eq!(header,96);assert_eq!(input.len(),32+header+image+payload);
   original_wire::invoke(&input[32..32+header],&input[32+header..32+header+image],&input[32+header+image..])
  },
  _=>panic!("unknown private oracle request")
 };
 io::stdout().write_all(&output).unwrap();
}
'''

def complete(raw,start,end):
    text=raw.decode();assert text.count(start)==1,start
    first=text.index(start);last=text.index(end,first)+len(end)
    return text[first:last]

class Oracle:
    def __init__(self,args,guard,build):
        self.guard=guard;self.build=build;self.args=args;self.calls=0
        self.root=args.output/"original-rust";self.root.mkdir()
        self.package=self.root/"oracle";(self.package/"src").mkdir(parents=True)
        self.environment=dict(os.environ);self.selection=shutil.which("rustc");assert self.selection
        guard.capture(Path(self.selection).resolve(strict=True))
        sysroot=Path(self.run("rust-sysroot",[self.selection,"+1.95.0","--print","sysroot"]).decode().strip()).resolve(strict=True)
        self.rustc=sysroot/"bin/rustc";self.cargo=sysroot/"bin/cargo"
        guard.capture(self.rustc);guard.capture(self.cargo)
        version=self.run("rust-version",[self.rustc,"-Vv"]).decode()
        cargo_version=self.run("cargo-version",[self.cargo,"-Vv"]).decode()
        assert "release: 1.95.0\n" in version and "commit-hash: "+RUST_COMMIT+"\n" in version
        assert "host: x86_64-unknown-linux-gnu\n" in version and "cargo 1.95.0 " in cargo_version
        for name,value in os.environ.items():
            assert not (value and (name.startswith("CARGO_PROFILE_") or name in
                ("RUSTC_BOOTSTRAP","RUSTC_FORCE_UNSTABLE","RUSTC_FORCE_INCREMENTAL"))),name
        self.environment.update(RUSTUP_TOOLCHAIN="1.95.0",RUSTC=str(self.rustc),CARGO_BUILD_RUSTC=str(self.rustc),
            RUSTC_WRAPPER="",RUSTC_WORKSPACE_WRAPPER="",CARGO_BUILD_RUSTC_WRAPPER="",
            CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER="",RUSTFLAGS="",CARGO_ENCODED_RUSTFLAGS="",
            CARGO_BUILD_RUSTFLAGS="",CARGO_BUILD_TARGET="x86_64-unknown-linux-gnu")
        folders=[self.package,*self.package.parents]
        cargo_home=Path(os.environ.get("CARGO_HOME",str(Path.home()/".cargo"))).absolute()
        configs={cargo_home/name for name in ("config","config.toml")}
        configs.update(folder/".cargo"/name for folder in folders for name in ("config","config.toml"))
        for path in sorted(configs):
            if os.path.lexists(path):
                config=tomllib.loads(guard.capture(path).decode())
                assert not ({"build","target","env","profile","unstable"}&set(config)),str(path)
            else:guard.missing(path)
        libdir=Path(self.run("rust-target-libraries",[self.rustc,"--sysroot",sysroot,"--print","target-libdir"]).decode().strip()).resolve(strict=True)
        self.libdir=libdir
        self.libraries={p.name:support.pin(guard.capture(p)) for p in sorted(libdir.iterdir()) if p.is_file()}
        assert any(p.startswith("libstd-") and p.endswith(".rlib") for p in self.libraries)
        std={name:guard.capture(sysroot/"lib/rustlib/src/rust/library"/name,row) for name,row in TIME.items()}
        authority=guard.capture(args.runtime/(P+"author_exec_path.py"));assert support.pin(authority)["sha256"]==EXEC_AUTHORITY
        node=[x for x in ast.parse(authority).body if isinstance(x,ast.Assign) and len(x.targets)==1
            and isinstance(x.targets[0],ast.Name) and x.targets[0].id=="AUTHORITIES"]
        assert len(node)==1;fixed=ast.literal_eval(node[0].value);assert fixed["rust_commit"]==RUST_COMMIT
        for row in fixed["rust_std"]:
            guard.capture(sysroot/"lib/rustlib/src/rust/library"/row["name"],{key:row[key] for key in ("bytes","sha256")})
        ssh=guard.capture(args.runtime/"src/mcp/runtime/ssh.rs");assert support.pin(ssh)["sha256"]==SSH
        native=guard.capture(args.runtime/"src/mcp/runtime/native_jobs.rs");assert support.pin(native)["sha256"]==NATIVE
        direct=guard.capture(args.runtime/"src/mcp/runtime/ssh_direct.rs");assert support.pin(direct)["sha256"]==DIRECT
        spawn_context=b'.with_context(|| format!("failed to start ssh for {}", request.target))?;'
        assert direct.count(spawn_context)==1
        self.spawn_prefix=spawn_context.split(b'format!("',1)[1].split(b'{}"',1)[0]
        unix=std["std/src/sys/pal/unix/time.rs"]
        parts={"__DECODE__":complete(ssh,"fn decode_remote_json<","\n}"),
            "__NATIVE_STRUCT__":complete(native,"pub(super) struct NativeJobInput {","\n}"),
            "__WIRE__":complete(native,"\tpub(super) fn wire(&self)","\n\t}"),
            "__TIMESPEC__":complete(unix,"pub(crate) struct Timespec {","\n}"),
            "__UNCHECKED__":complete(unix,"    const unsafe fn new_unchecked(","\n    }"),
            "__ADD__":complete(unix,"    pub fn checked_add_duration(","\n    }")}
        source=TEMPLATE
        for token,text in parts.items():assert source.count(token)==1;source=source.replace(token,text)
        source_path=self.package/"src/main.rs";source_path.write_text(source);guard.capture(source_path)
        original_manifest=tomllib.loads(guard.capture(args.runtime/"Cargo.toml").decode())
        original_lock=guard.capture(args.runtime/"Cargo.lock");lock=tomllib.loads(original_lock.decode())
        versions={}
        for name in ("anyhow","serde","serde_json"):
            versions[name],=(x["version"] for x in lock["package"] if x["name"]==name)
        features=original_manifest["dependencies"]["serde_json"]["features"]
        assert set(features)=={"float_roundtrip","raw_value"}
        manifest='[package]\nname="original-observation-operation"\nversion="0.0.0"\nedition="2024"\n[dependencies]\n'
        manifest+=f'anyhow="={versions["anyhow"]}"\nserde={{version="={versions["serde"]}",features=["derive"]}}\n'
        manifest+=f'serde_json={{version="={versions["serde_json"]}",features={json.dumps(features)}}}\n'
        (self.package/"Cargo.toml").write_text(manifest);guard.capture(self.package/"Cargo.toml")
        (self.package/"Cargo.lock").write_bytes(original_lock)
        graph=json.loads(self.run("cargo-metadata",[self.cargo,"metadata","--offline","--format-version","1"],cwd=self.package,timeout=180))
        derived=guard.capture(self.package/"Cargo.lock");reduced=tomllib.loads(derived.decode())
        expected={(p["name"],p["version"],p.get("checksum")) for p in lock["package"]}
        for p in reduced["package"]:
            if "source" in p:assert (p["name"],p["version"],p.get("checksum")) in expected,p
        self.dependencies={}
        for item in graph["packages"]:
            if item["source"] is None:continue
            root=Path(item["manifest_path"]).parent.resolve(strict=True)
            files={str(path.relative_to(root)):support.pin(guard.capture(path)) for path in sorted(root.rglob("*")) if path.is_file()}
            self.dependencies[str(root)]=files
        self.run("cargo-build",[self.cargo,"build","--offline","--locked","--message-format=json"],cwd=self.package,timeout=300)
        self.binary=Path(graph["target_directory"])/"x86_64-unknown-linux-gnu/debug/original-observation-operation"
        guard.capture(self.binary)
        self.report=dict(rust_version=version,cargo_version=cargo_version,rustc=str(self.rustc),cargo=str(self.cargo),
            original_ssh=support.pin(ssh),original_native_jobs=support.pin(native),original_direct=support.pin(direct),
            original_spawn_context=spawn_context.decode(),fixed_time_sources=TIME,
            original_complete_items={name:support.pin(raw.encode()) for name,raw in parts.items()},
            source=support.pin(source.encode()),target_libraries=self.libraries,dependency_sources=self.dependencies,
            serde_json_features=features,derive_lock_from_original=True,derived_lock=support.pin(derived),
            actual_compiled_binary=dict(path=str(self.binary),identity=support.pin(self.binary.read_bytes())),
            compiler_environment={name:self.environment[name] for name in ("RUSTUP_TOOLCHAIN","RUSTC","CARGO_BUILD_RUSTC",
                "RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_BUILD_RUSTC_WRAPPER","CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
                "RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","CARGO_BUILD_RUSTFLAGS","CARGO_BUILD_TARGET")},
            real_clock_syscall_executed=False,valid_nanoseconds_backing_only=True)

    def run(self,label,argv,wire=None,cwd=None,timeout=30):
        stdout=self.root/(label+".stdout");stderr=self.root/(label+".stderr")
        if wire is not None:
            request=self.root/(label+".stdin");request.write_bytes(wire);self.guard.capture(request)
        else:request=None
        started=time.monotonic_ns()
        with stdout.open("xb") as out,stderr.open("xb") as err:
            value=subprocess.run(list(map(str,argv)),input=wire,stdout=out,stderr=err,cwd=cwd,
                env=self.environment,timeout=timeout)
        row=dict(argv=list(map(str,argv)),cwd=str(cwd) if cwd else None,timeout_seconds=timeout,
            exit_code=value.returncode,elapsed_ns=time.monotonic_ns()-started,
            stdout=dict(path=str(stdout),identity=support.pin(self.guard.capture(stdout))),
            stderr=dict(path=str(stderr),identity=support.pin(self.guard.capture(stderr))))
        if request is not None:row["stdin"]=dict(path=str(request),identity=support.pin(wire))
        self.build.rows.append(row)
        assert value.returncode==0,(label,row,stderr.read_text(errors="replace")[-4096:])
        return stdout.read_bytes()

    def invoke(self,wire):
        self.calls+=1
        return self.run("case-"+str(self.calls),[self.binary],wire)

    def recheck(self):
        assert shutil.which("rustc")==self.selection
        assert self.libraries.keys()=={p.name for p in self.libdir.iterdir() if p.is_file()}
        for root,files in self.dependencies.items():
            assert files.keys()=={str(p.relative_to(root)) for p in Path(root).rglob("*") if p.is_file()}
        self.guard.recheck()
