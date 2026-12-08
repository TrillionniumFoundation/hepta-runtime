#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify the original master parent with its real native root worker."""
import ctypes,hashlib,json,os,subprocess,time,traceback
from pathlib import Path
import types
EXTRA=("parent.h","parent.S","parent_fixture.c","read_parent.py","qualify_parent.py","PARENT_OWNER.md")
WORKER=dict(bytes=9680,sha256="1b2b0ea3828a6b2175bf44229037fea5293760b2020f1cd6479d42969728ee39")
ORIGINAL_CONTROLS="authoring/ssh_master_lifecycle/qualify_owner_receipts.py"
def module(path,name):
    v=types.ModuleType(name);v.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),"exec",dont_inherit=True),v.__dict__);return v
def construct(context,worker,folder,driver,sources):
    read,put,pin,require=driver.read,driver.put,driver.pin,driver.require
    profile=json.loads(context.sources["authoring/current_ssh_mux/INPUTS.json"])
    previous=json.loads(context.sources["native/current_ssh_mux_d5e29598.json"])["members"]
    for label in ("master","wire","control"):
        definition=profile["members"][label];context.inputs["members"][label]=definition
        path=context.compiler.compile("current-root-parent-"+label,context.root/definition["source"],
            standalone=None,buffer_profile=definition["buffer_profile"])
        record=context.compiler.manifests[str(path)]
        require(record["image"]==previous[label]["image"] and record["source"]==previous[label]["source"],
                "fresh unchanged parent dependency differs from its original current profile")
        context.manifests[label]=path;context.members[label]=record
    area=context.args.output/"parent-build";area.mkdir()
    for name in ("parent.h","parent.S","parent_fixture.c","root.h","worker.h"):
        put(area/name,sources[name])
    for name in ("root.o","image.o","worker.o","worker_observer_fixture.o","root.bin"):
        put(area/name,read(worker/name))
    asm='.intel_syntax noprefix\n.section .text\n'
    for label,symbol in (("master","ssh_master_owner_hia"),("wire","ssh_master_wire_hia"),("control","ssh_master_control_hia")):
        manifest=context.manifests[label];meta=json.loads(read(manifest));image=read(manifest.parent/meta["image"])
        require(pin(image)==context.members[label]["image"],"actual dependency image changed")
        put(area/(label+".bin"),image)
        asm+=f'.balign 16\n.global {symbol}\n.type {symbol},@function\n{symbol}:\n.incbin "{label}.bin"\n.size {symbol},.-{symbol}\n'
    asm+='.section .note.GNU-stack,"",@progbits\n';put(area/"dependencies.S",asm.encode())
    commands=[["as","--64","--fatal-warnings","-o",n+".o",n+".S"] for n in ("parent","dependencies")]
    commands.append(["ld","-shared","-nostdlib","--no-undefined","--fatal-warnings","--build-id=none",
        "-Bsymbolic-functions","-z","noexecstack","-z","text","-o","parent-root.so",
        "parent.o","root.o","worker.o","image.o","dependencies.o"])
    commands.append(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fno-stack-protector","-no-pie",
        "parent_fixture.c","worker_observer_fixture.o","-L.","-Wl,-rpath,$ORIGIN","-Wl,--build-id=none",
        "-Wl,--fatal-warnings","-Wl,-z,noexecstack","-l:parent-root.so","-o","parent-fixture"])
    commands+=[["nm","--undefined-only","parent-root.so"],["readelf","-dW","parent-root.so"],
        ["readelf","-rW","parent-root.so"],["readelf","-lW","parent-root.so"],
        ["nm","--defined-only","--extern-only","--format=posix","parent-root.so"]]
    logs=[]
    for i,argv in enumerate(commands):
        r=subprocess.run(argv,cwd=area,capture_output=True,timeout=60)
        put(area/f"command-{i}.stdout",r.stdout);put(area/f"command-{i}.stderr",r.stderr)
        logs.append(dict(argv=argv,exit_code=r.returncode,stdout=pin(r.stdout),stderr=pin(r.stderr)))
        require(r.returncode==0 and not r.stderr,"parent/root native construction refused: "+repr(argv))
    require(not read(area/"command-4.stdout"),"parent imports an external runtime")
    require(b"NEEDED" not in read(area/"command-5.stdout") and b"TEXTREL" not in read(area/"command-5.stdout"),
            "parent requires a runtime library or executable patch")
    require(b"R_X86_64" not in read(area/"command-6.stdout") and b"RWE" not in read(area/"command-7.stdout"),
            "parent retains dynamic relocation or writable executable memory")
    exports={}
    for line in read(area/"command-8.stdout").decode().splitlines():
        name,kind,*rest=line.split();require(name not in exports and kind=="T","mutable or ambiguous parent export");exports[name]=kind
    expected={"ssh_root_async_"+n for n in ("start","step","advance","view","retire")}
    expected|={"ssh_root_worker_"+n for n in ("new","queue","poll","view","close","join")}
    expected|={"ssh_master_root_"+n for n in ("start","poll","flags","ack","advance","view","retire")}
    expected|={"ssh_root_hia","ssh_master_owner_hia","ssh_master_wire_hia","ssh_master_control_hia"}
    require(set(exports)==expected,"actual parent entry inventory differs")
    library=ctypes.CDLL(str(area/"parent-root.so"),mode=os.RTLD_LOCAL|os.RTLD_NOW)
    for label,symbol in (("root","ssh_root_hia"),("master","ssh_master_owner_hia"),("wire","ssh_master_wire_hia"),("control","ssh_master_control_hia")):
        b=read(area/(label+".bin"))
        require(ctypes.string_at(ctypes.cast(getattr(library,symbol),ctypes.c_void_p).value,len(b))==b,
                "actual parent RX differs from complete admitted native compilation")
        with context.compiler.open_module(context.manifests[label]) as image:
            require(ctypes.string_at(image._address,image._size)==b,"original current loader RX differs")
    members={("owner" if n=="master" else n):dict(manifest_path=str(p),manifest=pin(read(p)),image=context.members[n]["image"])
             for n,p in context.manifests.items()}
    report=dict(schema="hepta.runtime.current-parent-root-worker-build.v1",status="PASS",members=members,
        compiler=context.compiler.identity,runtime=context.compiler.runtime_tuple,qualification_author=context.author,
        original_worker_qualifier=WORKER,original_worker_build=pin(read(worker/"BUILD.json")),
        source={n:pin(sources[n]) for n in EXTRA},commands=logs,
        runtime_object=pin(read(area/"parent-root.so")),private_fixture=pin(read(area/"parent-fixture")),
        unchanged_actual_hia_policy_images=True,runtime_c_required=False,runtime_libc_required=False,
        physical_root_worker_integrated=True,complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    put(area/"BUILD.json",report);context.register_build(area)
    return area
def main():
    folder=Path(__file__).resolve(strict=True).parent
    raw=(folder/"qualify_worker.py").read_bytes()
    assert dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())==WORKER
    worker=module(folder/"qualify_worker.py","complete_original_owned_worker")
    worker.EXTRA=(*worker.EXTRA,*EXTRA)
    original_construct=worker.construct;captured={}
    def add(context,original,folder,driver,sources):
        area=original_construct(context,original,folder,driver,sources)
        built=construct(context,area,folder,driver,sources)
        captured.update(context=context,driver=driver,build=built)
        return area
    worker.construct=add
    worker.main()
    context,driver,build=(captured[n] for n in ("context","driver","build"))
    read,put,pin,require=driver.read,driver.put,driver.pin,driver.require
    worker_report=read(context.args.output/"WORKER_QUALIFICATION.json")
    require(json.loads(worker_report)["status"]=="CURRENT_ROOT_OWNED_WORKER_NATIVE_PASS","complete original worker did not pass")
    # Only the import/admission entry of this complete original controls program
    # is derived by the original current driver. All original guards remain.
    previous=context.program
    def program(relative,builder=False):
        if relative==ORIGINAL_CONTROLS:
            require(not builder,"original receipt program cannot be a builder")
            return driver.Context.program(context,relative,builder=False)
        return previous(relative,builder)
    context.program=program
    report=dict(schema="hepta.runtime.current-master-parent-root-worker-qualification.v1",status="INCOMPLETE",
        qualification_author=context.author,compiler=context.compiler.identity,runtime=context.compiler.runtime_tuple,
        source_binding=pin(context.compiler.binding_raw),complete_original_worker_qualification=pin(worker_report),
        construction=pin(read(build/"BUILD.json")),members=context.members,
        complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    started=time.monotonic_ns()
    try:
        report["original_controls_stage"]=context.invoke(ORIGINAL_CONTROLS,"parent-original-controls",
            ["--runtime",context.args.runtime,"--build",build,"--output",context.args.output/"parent-original-controls"])
        original=json.loads(read(context.args.output/"parent-original-controls/report.json"))
        require(original["status"]=="NATIVE_OWNER_RECEIPTS_PASS" and len(original["cases"])==44,"original parent controls incomplete")
        report["original_controls"]=original["cases"]
        area=context.args.output/"parent-native";area.mkdir()
        argv=["/usr/bin/strace","-f","-s","300","-o",str(area/"native.trace"),"-e",
            "trace=clone,clone3,execve,exit,exit_group,rt_sigprocmask,futex,eventfd2,mmap,mprotect,munmap,close,openat,fstat,readlinkat,getrandom,mkdirat,newfstatat,unlinkat",
            str(build/"parent-fixture"),str(area)]
        process_started=time.monotonic_ns();r=subprocess.run(argv,capture_output=True,timeout=60,umask=0o022)
        put(area/"stdout",r.stdout);put(area/"stderr",r.stderr)
        report["process"]=dict(argv=argv,exit_code=r.returncode,timed_out=False,timeout_seconds=60,
            elapsed_ns=time.monotonic_ns()-process_started,stdout=pin(r.stdout),stderr=pin(r.stderr),original_child_joined=True)
        require(r.returncode==0 and not r.stderr,"actual parent/root worker fixture failed")
        physical=json.loads(r.stdout);require(physical["status"]=="MASTER_PARENT_ROOT_WORKER_PASS","actual parent/root fixture did not pass")
        reader=module(folder/"read_parent.py","complete_parent_root_readback")
        root_reader=module(folder/"read_root.py","complete_original_root_reader")
        trace_name="authoring/ssh_original_group/qualify.py"
        require(trace_name in context.sources,"trace reader outside complete captured domain")
        trace=module(context.root/trace_name,"original_parent_root_trace_reader")
        report["readback"]=reader.inspect(context,area,driver,root_reader,trace,physical)
        context.recheck()
        report.update(status="CURRENT_MASTER_PARENT_ROOT_WORKER_NATIVE_PASS",original_parent_policy_unchanged=True,
            exact_root_worker_ticket_completion_bound=True,all_source_and_artifact_bytes_terminal_reread=True)
    except BaseException:
        report["error"]=traceback.format_exc();raise
    finally:
        report["elapsed_ns"]=time.monotonic_ns()-started
        report["source_transformations"]=context.relations
        put(context.args.output/"PARENT_QUALIFICATION.json",report)
        print(json.dumps(dict(status=report["status"],output=str(context.args.output))),flush=True)
if __name__=="__main__":
    os.umask(0o022);main()
