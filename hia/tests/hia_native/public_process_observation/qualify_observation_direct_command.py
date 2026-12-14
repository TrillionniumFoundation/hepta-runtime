#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare native HIA argv bytes with the unchanged Rust ssh_base function."""
import argparse
import ast
import ctypes
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T
RUST_COMMIT="59807616e1fa2540724bfbac14d7976d7e4a3860"
AUTHORITY="208a04a56fcf25e15fbcc12753613f337b806dae6e56569fd38e2399e6436544"
SSH="4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063"
RUST=r'''
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::{Command,Stdio};
pub struct HostConfig { ssh_target: String }
__SSH_BASE__
fn word(raw:&[u8],at:usize)->usize {
    u64::from_le_bytes(raw[at..at+8].try_into().unwrap()) as usize
}
fn number(out:&mut Vec<u8>,value:u64){out.extend_from_slice(&value.to_le_bytes());}
fn field(out:&mut Vec<u8>,raw:&[u8]){
    number(out,raw.len() as u64);out.extend_from_slice(raw);out.push(0);
}
fn main(){
    let mut input=Vec::new();io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(&input[..8],b"PJODCQ01");
    let target=word(&input,8);let remote=word(&input,16);
    let environment=word(&input,24);let count=word(&input,32);
    let payload=word(&input,40);assert_eq!(input.len(),64+target+remote+environment+payload);
    let host=HostConfig{ssh_target:String::from_utf8(input[64..64+target].to_vec()).unwrap()};
    let command_text=String::from_utf8(input[64+target..64+target+remote].to_vec()).unwrap();
    let mut command=ssh_base(&host);command.arg(&command_text);
    let mut output=b"PJODCR01".to_vec();
    if host.ssh_target.as_bytes().contains(&0)||command_text.as_bytes().contains(&0){
        // Only the original std invalid-NUL path is executed. Normal cases
        // inspect the actual Command; they never invoke ssh or a shell.
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let error=command.spawn().expect_err("NUL argument was accepted");
        assert_eq!(error.kind(),io::ErrorKind::InvalidInput);
        assert_eq!(error.raw_os_error(),None);
        assert_eq!(error.to_string(),"nul byte found in provided data");
        // Zero records the absence of an OS errno. It is not EINVAL.
        for value in [1,0,0,205,0,0,0]{number(&mut output,value);}
        io::stdout().write_all(&output).unwrap();return;
    }
    let program=command.get_program().as_bytes();
    let mut arguments=vec![program];
    arguments.extend(command.get_args().map(|value|value.as_bytes()));
    assert_eq!(program,b"ssh");assert_eq!(arguments.len(),12);
    let mut body=program.to_vec();body.push(0);
    for value in &arguments{field(&mut body,value);}
    let start=64+target+remote;
    body.extend_from_slice(&input[start..start+environment]);
    let frame=64+body.len();
    for value in [0,frame as u64,payload as u64,0,0,0,0]{number(&mut output,value);}
    output.extend_from_slice(b"HSDCMD01");
    for value in [program.len() as u64,arguments.len() as u64,count as u64,7,frame as u64,0,0]{number(&mut output,value);}
    output.extend_from_slice(&body);output.extend_from_slice(&input[start+environment..]);
    io::stdout().write_all(&output).unwrap();
}
'''

def pack(*values):return struct.pack("<"+"Q"*len(values),*values)
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]

def original_function(raw):
    text=raw.decode();anchor="pub fn ssh_base("
    assert text.count(anchor)==1
    start=text.index(anchor);end=text.index("\n}",start)+2
    selected=text[start:end]
    assert selected.startswith("pub fn ssh_base(host: &HostConfig) -> Command {")
    assert selected.count("{")==selected.count("}")==1
    return selected

def execute(build,label,argv,input_path,timeout=30):
    stdout=build.output/(label+".stdout");stderr=build.output/(label+".stderr")
    import time
    start=time.monotonic_ns()
    with input_path.open("rb") as inp,stdout.open("xb") as out,stderr.open("xb") as err:
        value=subprocess.run(list(map(str,argv)),stdin=inp,stdout=out,stderr=err,timeout=timeout)
    row=dict(argv=list(map(str,argv)),timeout_seconds=timeout,exit_code=value.returncode,
        elapsed_ns=time.monotonic_ns()-start,stdin=dict(path=str(input_path),identity=support.pin(build.guard.capture(input_path))),
        stdout=dict(path=str(stdout),identity=support.pin(build.guard.capture(stdout))),
        stderr=dict(path=str(stderr),identity=support.pin(build.guard.capture(stderr))))
    build.rows.append(row)
    assert value.returncode==0 and not stderr.read_bytes(),row
    return stdout.read_bytes()

def oracle(args,guard,build):
    # The authority supplies fixed std source pins; it is parsed as data and
    # never imports an unbound authoring or qualification tree.
    path=args.runtime/(P+"author_exec_path.py");raw=guard.capture(path)
    assert support.pin(raw)["sha256"]==AUTHORITY
    nodes=[n for n in ast.parse(raw).body if isinstance(n,ast.Assign) and len(n.targets)==1
           and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="AUTHORITIES"]
    assert len(nodes)==1
    authority=ast.literal_eval(nodes[0].value);assert authority["rust_commit"]==RUST_COMMIT
    selected=shutil.which("rustc");assert selected
    shim=Path(selected).resolve(strict=True);guard.capture(shim)
    sysroot=Path(build.run("rust-sysroot",[selected,"+1.95.0","--print","sysroot"]).decode().strip()).resolve(strict=True)
    rustc=sysroot/"bin/rustc";guard.capture(rustc)
    version=build.run("rust-version",[rustc,"-Vv"]).decode()
    assert "release: 1.95.0\n" in version and "commit-hash: "+RUST_COMMIT+"\n" in version
    assert "host: x86_64-unknown-linux-gnu\n" in version
    for row in authority["rust_std"]:
        guard.capture(sysroot/"lib/rustlib/src/rust/library"/row["name"],{k:row[k] for k in ("bytes","sha256")})
    libdir=Path(build.run("rust-target-libraries",[rustc,"--sysroot",sysroot,"--print","target-libdir"]).decode().strip()).resolve(strict=True)
    libraries={str(p.relative_to(libdir)):support.pin(guard.capture(p)) for p in sorted(libdir.iterdir()) if p.is_file()}
    assert libraries and any(name.startswith("libstd-") and name.endswith(".rlib") for name in libraries)
    ssh=guard.capture(args.runtime/"src/mcp/runtime/ssh.rs");assert support.pin(ssh)["sha256"]==SSH
    function=original_function(ssh);source=args.output/"original-command.rs"
    source.write_text(RUST.replace("__SSH_BASE__",function));guard.capture(source)
    binary=args.output/"original-command"
    build.run("compile-original-command",[rustc,"--sysroot",sysroot,"--edition=2024","-O",source,"-o",binary],180)
    guard.capture(binary)
    return binary,dict(actual_rustc=str(rustc),rustc=support.pin(rustc.read_bytes()),version=version,
        actual_rustup_selector=selected,selector_identity=support.pin(shim.read_bytes()),
        source=support.pin(source.read_bytes()),original_ssh_base=support.pin(function.encode()),
        complete_original_function_unchanged=True,standard_command_backing=True,
        rust_std=authority["rust_std"],target_library_directory=str(libdir),target_libraries=libraries)

def request(target,command,environment,payload):
    encoded=b"".join(pack(len(value))+value+b"\0" for value in environment)
    return b"PJODCQ01"+pack(len(target),len(command),len(encoded),len(environment),len(payload),0,0)+target+command+encoded+payload

def fixtures():
    targets=(b"",b"native-loopback",b"user@host", "用户@本地主机".encode(),b"-option-like",b"host with\nspace")
    commands=(b"",b"'entry'",b"'a'\"'\"'b'",b"sudo -n /usr/local/libexec/hepta-runtime-jobctl",
        b"'python3' -c 'print(1)'", "'/路径/本地观察'".encode())
    environments=([],[b"PATH=/usr/bin:/bin",b"LC_ALL=C"],[b"RAW=\xff\xfe",b"EMPTY=",b"WITH_EQUALS=a=b"],
        [b"DUP=first",b"DUP=second",b"PATH="])
    for i,target in enumerate(targets):
        for j,command in enumerate(commands):
            values=environments[(i+j)%len(environments)]
            yield f"original-argv-{i}-{j}",request(target,command,values,b"\x00\xff{opaque}\n"),False
    for name,target,command,env,payload in (
        ("large-target",b"h"*65536,b"command",[],b""),
        ("large-remote-command",b"host",b"'"+b"q"*131072+b"'",[b"A=B"],b"bytes"),
        ("large-inherited-environment",b"host",b"command",[b"E="+b"x"*131072],b""),
        ("actual-environment-snapshot",b"host",b"command",[k+b"="+v for k,v in os.environb.items()],b""),
        ("native-image-sized-input",b"host",b"'/admitted/entry'",[b"PATH="],b"HIAJEX01"+bytes((4<<20)+65528)),
        ("nul-target",b"before\0after",b"command",[],b""),
        ("nul-command",b"host",b"before\0after",[],b""),
    ):
        yield name,request(target,command,env,payload),name.startswith("nul-")

def native_controls(module,scope):
    rows=[];base=request(b"host",b"command",[b"K=V"],b"payload")
    def changed(offset,value):
        b=bytearray(base);struct.pack_into("<Q",b,offset,value);return bytes(b)
    malformed=[("short-header",base[:63]),("wrong-magic",b"BADMAGIC"+base[8:]),
        ("reserved-48",changed(48,1)),("reserved-56",changed(56,1)),
        ("target-overflow",changed(8,(1<<64)-1)),("command-overflow",changed(16,(1<<64)-1)),
        ("environment-overflow",changed(24,(1<<64)-1)),("count-overflow",changed(32,(1<<64)-1)),
        ("payload-overflow",changed(40,(1<<64)-1)),("missing-environment",changed(24,0)),
        ("missing-count",changed(32,0)),("trailing-byte",base+b"x"),
        ("missing-byte",base[:-1])]
    at=64+4+7
    nul=bytearray(base);nul[at+8]=0;malformed.append(("embedded-environment-nul",bytes(nul)))
    terminator=bytearray(base);terminator[at+11]=1;malformed.append(("environment-terminator",bytes(terminator)))
    length=bytearray(base);struct.pack_into("<Q",length,at,1<<63);malformed.append(("environment-record-overflow",bytes(length)))
    Guarded=scope["Guarded"];call=scope["native_call"]
    for label,wire in malformed:
        with Guarded(4096) as out,Guarded(64) as work:
            ctypes.memset(out.address,0xa5,out.size);ctypes.memset(work.address,0x3c,work.size)
            code=call(module,wire,out,work)
            assert code==0xffffffff and out.read(out.size)==b"\xa5"*out.size and work.read(work.size)==b"\x3c"*work.size,label
        rows.append(dict(case=label,status="PASS",return_word=code,output_unchanged=True,work_unchanged=True))
    for capacity in (8,31,63):
        with Guarded(capacity) as out,Guarded(64) as work:
            ctypes.memset(out.address,0xa5,out.size)
            code=call(module,base,out,work);assert code==0xfffffffe and out.read(out.size)==b"\xa5"*out.size
        rows.append(dict(case="short-output-"+str(capacity),status="PASS",return_word=code,output_unchanged=True))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","build"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.observation-direct-command-qualification.v1",status="FAIL")
    modules={}
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","RUSTC_BOOTSTRAP","RUSTC_FORCE_UNSTABLE",
                     "RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS"):
            assert not os.environ.get(name),name
        assert os.environ.get("RUSTUP_TOOLCHAIN") in (None,"1.95.0")
        guard=support.Guard();guard.capture(Path(__file__));guard.capture(Path(support.__file__))
        assert guard.capture(Path(__file__))==guard.capture(args.runtime/(T+Path(__file__).name))
        assert guard.capture(Path(support.__file__))==guard.capture(args.runtime/(T+"preflight_native_support.py"))
        closure=support.python_closure(args.runtime,[args.runtime/"scripts/public_hia_service_compiler.py"],guard)
        builder=support.load(args.runtime/(T+"build_observation_direct_command.py"),"observation_direct_command_builder",guard)
        construction_raw=guard.capture(args.build/"CONSTRUCTION.json");construction=json.loads(construction_raw)
        assert construction["schema"]=="hepta.runtime.observation-direct-command-build.v1" and construction["status"]=="PASS"
        assert construction["all_inputs_terminal_reread"] and construction["author_regeneration_byte_exact"]
        assert set(construction["sources"])==builder.SOURCES and set(construction["components"])=={"direct_command"}
        for name,row in construction["sources"].items():guard.capture(args.runtime/name,row)
        for name,row in construction["qualification_inputs"].items():guard.capture(Path(name),row)
        support.components(args.runtime,args.hepta,args.build,construction,guard)
        sys.path.insert(0,str(args.runtime/"scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        readback=args.output/"complete-compiler-readback";readback.mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,readback)
        guard.capture(readback/"COMPILER_ADMISSION.json")
        previous=json.loads(guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
        for field in ("source_identity","compiler","profile"):assert previous[field]==compiler.authority[field]
        scope,selected=support.loader(args.runtime,guard);guard.recheck()
        modules=scope["load_images"](args.runtime,args.build)
        build=support.Build(args.output,guard);binary,rust=oracle(args,guard,build)
        rows=[];Guarded=scope["Guarded"];call=scope["native_call"]
        fixtures_root=args.output/"fixtures";fixtures_root.mkdir()
        for index,(label,wire,nul) in enumerate(fixtures()):
            input_path=fixtures_root/(label+".bin");input_path.write_bytes(wire);guard.capture(input_path)
            expected=execute(build,"original-"+str(index),[binary],input_path)
            assert expected[:8]==b"PJODCR01" and len(expected)>=64
            capacity=len(expected)
            with Guarded(capacity) as out,Guarded(64) as work:
                ctypes.memset(out.address,0xa5,out.size);ctypes.memset(work.address,0x3c,work.size)
                code=call(modules["direct_command"],wire,out,work)
                assert code==len(expected) and out.read(code)==expected,(label,code,len(expected))
                assert work.read(work.size)==b"\x3c"*work.size,label
            growth=[]
            if not nul:
                for size in (64,capacity-1):
                    with Guarded(size) as out,Guarded(64) as work:
                        ctypes.memset(out.address,0xa5,size);ctypes.memset(work.address,0x3c,work.size)
                        code=call(modules["direct_command"],wire,out,work)
                        assert code==0xffffffd0 and out.read(32)==b"HGRWS002"+pack(2,capacity,0),label
                        assert out.read(size)[32:]==b"\xa5"*(size-32) and work.read(work.size)==b"\x3c"*work.size
                    growth.append(size)
            rows.append(dict(case=label,input=support.pin(wire),actual_complete_output=support.pin(expected),
                original_function_comparison=True,exact_capacity=True,growth_capacities=growth,
                work_unchanged=True,original_invalid_nul_spawn=nul,status="PASS"))
        controls=native_controls(modules["direct_command"],scope)
        for module in modules.values():module.close()
        modules={}
        assert sorted(rust["target_libraries"])==sorted(p.name for p in Path(rust["target_library_directory"]).iterdir() if p.is_file())
        assert shutil.which("rustc")==rust["actual_rustup_selector"]
        compiler._recheck();build.recheck();guard.recheck()
        result.update(status="PASS",construction=support.pin(construction_raw),original=rust,
            cases=rows,controls=controls,original_command_cases=len(rows),malformed_and_capacity_controls=len(controls),
            selected_original_loader=selected,commands=build.rows,tools=build.selections,
            python_import_sources=closure,actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime,guard),
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            original_argv_function_executed=True,original_invalid_nul_spawn_calls=sum(row["original_invalid_nul_spawn"] for row in rows),
            actor_constructed=False,actor_executed=False,ssh_network_executed=False,
            configured_host_validation_executed=False,invalid_nul_queue_order_qualified=False,
            deadline_established_or_replaced=False,public_route_qualified=False)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        for module in modules.values():module.close()
        support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status=result["status"],cases=result["original_command_cases"],controls=len(result["controls"]))),flush=True)

if __name__=="__main__":main()
