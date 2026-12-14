#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify real master effects on the original owned native blocking worker."""
import ctypes,hashlib,json,os,subprocess,time,traceback,types
from pathlib import Path
PARENT=dict(bytes=11493,sha256="eeb0d1ad4fb25243c2b82f003ed4d6aea993683c4e1b51efce54da27a0c0d596")
EXTRA=("derive_effect_worker.py","effect_worker.S","EFFECTS_OWNER.md","derive_effects.py",
       "effect_parent.S","effects.h","effects.S","effects_fixture.c","derive_effect_cases.py",
       "read_effects.py","qualify_effects.py")
ADDITIONAL=("authoring/ssh_group_async/bridge.S",)
BUILDER="authoring/ssh_master_lifecycle/build_owner.py"
ORIGINAL="authoring/ssh_master_lifecycle/qualify_owner.py"
GENERATED="independent-owned-master-nine-cases"
def module(path,name,raw=None):
    raw=path.read_bytes() if raw is None else raw;m=types.ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__);return m
def construct(context,parent_build,worker_build,folder,driver,sources):
    read,put,pin,require=driver.read,driver.put,driver.pin,driver.require
    for name in ADDITIONAL:
        require(name not in context.sources,"additional input already belongs to another capture")
        context.source_identity[name]=driver.git_file(context.root,context.args.runtime_commit,name)
        context.sources[name]=read(context.root/name)
    profile=json.loads(context.sources["authoring/current_ssh_mux/INPUTS.json"])
    selected=profile["members"]["group"];context.inputs["members"]["group"]=selected
    manifest=context.compiler.compile("current-owned-master-group",context.root/selected["source"],
        standalone=None,buffer_profile=selected["buffer_profile"])
    record=context.compiler.manifests[str(manifest)]
    prior=json.loads(context.sources["native/current_ssh_mux_d5e29598.json"])["members"]["group"]
    require(record["image"]==prior["image"] and record["source"]==prior["source"],"fresh group image differs from its separate current profile")
    context.manifests["group"]=manifest;context.members["group"]=record
    area=context.args.output/"effects-build";area.mkdir()
    for name in ("effects.h","effects_fixture.c","root.h","worker.h","parent.h","worker_fixture.c","parent_fixture.c"):
        put(area/name,sources[name])
    for name in ("root.o","image.o","root.bin","worker_observer_fixture.o"):
        put(area/name,read(worker_build/name))
    for name in ("dependencies.o","master.bin","wire.bin","control.bin"):
        put(area/name,read(parent_build/name))
    worker_author=module(folder/"derive_effect_worker.py","owned_effect_worker_deriver",sources["derive_effect_worker.py"])
    worker,worker_relation=worker_author.derive(folder)
    author=module(folder/"derive_effects.py","owned_master_effect_deriver",sources["derive_effects.py"])
    generated,relation=author.derive(context.root,folder)
    generated["effect-worker.S"]=worker
    for name,raw in generated.items():put(area/name,raw)
    put(area/"WORKER_SOURCE_RELATION.json",worker_relation);put(area/"EFFECT_SOURCE_RELATION.json",relation)
    metadata=json.loads(read(manifest));group=read(manifest.parent/metadata["image"])
    require(pin(group)==record["image"],"compiled group image changed")
    put(area/"group.bin",group)
    put(area/"group-image.S",b'.intel_syntax noprefix\n.section .text\n.balign 16\n.global ssh_original_group_hia\n.type ssh_original_group_hia,@function\nssh_original_group_hia:\n.incbin "group.bin"\n.size ssh_original_group_hia,.-ssh_original_group_hia\n.section .note.GNU-stack,"",@progbits\n')
    case_author=module(folder/"derive_effect_cases.py","owned_master_case_deriver",sources["derive_effect_cases.py"])
    case_raw,case_relation=case_author.derive(context.root)
    put(area/"qualify_effects_cases.py",case_raw);put(area/"CASE_SOURCE_RELATION.json",case_relation)
    names=("master-effects","effect-parent","effect-group","effect-worker","group-image")
    commands=[["as","--64","--fatal-warnings","-o",n+".o",n+".S"] for n in names]
    commands.append(["ld","-shared","-nostdlib","--no-undefined","--fatal-warnings","--build-id=none",
        "-Bsymbolic-functions","-z","noexecstack","-z","text","-o","master-effects.so",
        *(n+".o" for n in names),"root.o","image.o","dependencies.o"])
    for source,target in (("effects_fixture.c","master-owner"),("worker_fixture.c","unbound-worker-fixture"),("parent_fixture.c","unbound-parent-fixture")):
        commands.append(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fno-stack-protector","-no-pie",
            source,"worker_observer_fixture.o","-L.","-Wl,-rpath,$ORIGIN","-Wl,--build-id=none",
            "-Wl,--fatal-warnings","-Wl,-z,noexecstack","-l:master-effects.so","-o",target])
    gates={"undefined":["nm","--undefined-only","master-effects.so"],
        "dynamic":["readelf","-dW","master-effects.so"],"relocations":["readelf","-rW","master-effects.so"],
        "segments":["readelf","-lW","master-effects.so"],
        "exports":["nm","--defined-only","--extern-only","--format=posix","master-effects.so"]}
    logs=[]
    def run(argv,label):
        result=subprocess.run(argv,cwd=area,capture_output=True,timeout=60)
        put(area/(label+".stdout"),result.stdout);put(area/(label+".stderr"),result.stderr)
        logs.append(dict(argv=argv,exit_code=result.returncode,stdout=pin(result.stdout),stderr=pin(result.stderr)))
        require(result.returncode==0 and not result.stderr,"native effects construction refused: "+repr(argv))
        return result.stdout
    for i,argv in enumerate(commands):run(argv,"command-"+str(i))
    actual={n:run(argv,"gate-"+n) for n,argv in gates.items()}
    require(not actual["undefined"] and b"NEEDED" not in actual["dynamic"] and b"TEXTREL" not in actual["dynamic"],
        "owned effects imports an external runtime or text patch")
    require(b"R_X86_64" not in actual["relocations"] and b"RWE" not in actual["segments"],"owned effects memory/relocation invariant differs")
    exports={}
    for line in actual["exports"].decode().splitlines():
        name,kind,*tail=line.split();require(name not in exports and kind=="T","mutable/ambiguous effects export");exports[name]=kind
    expected={"ssh_root_async_"+n for n in ("start","step","advance","view","retire")}
    expected|={"ssh_root_worker_"+n for n in ("new","queue","poll","view","close","join","bind_effects")}
    expected|={"ssh_master_root_"+n for n in ("start","poll","flags","ack","advance","view","retire","bound_ack")}
    expected|={"ssh_master_effects_"+n for n in ("init","prepare","step","view","retireable")}
    expected|={"ssh_master_async_poll"}|{"ssh_group_async_"+n for n in ("start","step","restart","view")}
    symbols={"root":"ssh_root_hia","master":"ssh_master_owner_hia","wire":"ssh_master_wire_hia",
        "control":"ssh_master_control_hia","group":"ssh_original_group_hia"}
    expected|=set(symbols.values());require(set(exports)==expected,"native effects API inventory differs")
    library=ctypes.CDLL(str(area/"master-effects.so"),mode=os.RTLD_LOCAL|os.RTLD_NOW)
    for label,symbol in symbols.items():
        image=read(area/(label+".bin"));require(pin(image)==context.members[label]["image"],"linked input image differs")
        require(ctypes.string_at(ctypes.cast(getattr(library,symbol),ctypes.c_void_p).value,len(image))==image,
            "linked native RX differs from actual current compilation")
        with context.compiler.open_module(context.manifests[label]) as admitted:
            require(ctypes.string_at(admitted._address,admitted._size)==image,"original current loader RX differs")
    report=dict(schema="hepta.runtime.current-owned-master-effects-build.v1",status="PASS",
        compiler=context.compiler.identity,runtime=context.compiler.runtime_tuple,qualification_author=context.author,
        original_parent_build=pin(read(parent_build/"BUILD.json")),original_worker_build=pin(read(worker_build/"BUILD.json")),
        additional_runtime_inputs={n:context.source_identity[n] for n in ADDITIONAL},
        source={n:pin(sources[n]) for n in EXTRA},members=context.members,commands=logs,exports=exports,
        runtime_object=pin(read(area/"master-effects.so")),executable=pin(read(area/"master-owner")),
        worker_relation=worker_relation,effect_relation=relation,case_relation=case_relation,
        runtime_c_required=False,runtime_libc_required=False,mutable_global_state=False,
        actual_native_qualified=False,retained_root_error_custody_qualified=False,
        complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    put(area/"BUILD.json",report);context.register_build(area);return area
def main():
    folder=Path(__file__).resolve(strict=True).parent;raw=(folder/"qualify_parent.py").read_bytes()
    assert dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())==PARENT
    parent=module(folder/"qualify_parent.py","complete_original_parent_qualification",raw)
    parent.EXTRA=(*parent.EXTRA,*EXTRA);old=parent.construct;captured={}
    def add(context,worker,folder,driver,sources):
        previous=old(context,worker,folder,driver,sources)
        build=construct(context,previous,worker,folder,driver,sources)
        captured.update(context=context,driver=driver,build=build)
        return previous
    parent.construct=add;parent.main()
    context,driver,build=(captured[n] for n in ("context","driver","build"))
    read,put,pin,require=driver.read,driver.put,driver.pin,driver.require
    previous=context.program
    def program(relative,builder=False):
        if relative==GENERATED:
            require(not builder,"owned cases cannot build an image")
            target=build/"qualify_effects_cases.py";raw=read(target)
            relation=json.loads(read(build/"CASE_SOURCE_RELATION.json"))
            require(pin(raw)==relation["derived"],"owned cases source differs from complete inverse")
            value=types.ModuleType("owned_master_nine_cases");value.__file__=str(target)
            value.GENERATED_PROGRAM_SHA256=pin(raw)["sha256"]
            exec(compile(raw,str(target),"exec",dont_inherit=True),value.__dict__)
            context.relations[relative]=relation;return value
        if (relative,builder) in ((BUILDER,True),(ORIGINAL,False)):
            return driver.Context.program(context,relative,builder=builder)
        return previous(relative,builder)
    context.program=program
    report=dict(schema="hepta.runtime.current-owned-master-effects-qualification.v1",status="INCOMPLETE",
        runtime=context.compiler.runtime_tuple,compiler=context.compiler.identity,qualification_author=context.author,
        source_binding=pin(context.compiler.binding_raw),construction=pin(read(build/"BUILD.json")),
        complete_original_parent_qualification=pin(read(context.args.output/"PARENT_QUALIFICATION.json")),
        retained_root_error_custody_qualified=False,complete_master_async_integrated=False,
        public_hub_integrated=False,production_activated=False)
    started=time.monotonic_ns()
    try:
        report["stages"]=[]
        original_build=context.args.output/"effects-original-owner-build"
        report["stages"].append(context.invoke(BUILDER,"effects-original-owner-build",
            ["--runtime",context.root,"--compiler",context.args.hepta,"--bootstrap",context.args.cold.parent,"--output",original_build],builder=True))
        context.register_build(original_build)
        report["stages"].append(context.invoke(ORIGINAL,"effects-original-owner-native",
            ["--runtime",context.root,"--build",original_build,"--output",context.args.output/"effects-original-owner-native"]))
        original=json.loads(read(context.args.output/"effects-original-owner-native/worker-report.json"))
        require(original["status"]=="NATIVE_MASTER_OWNER_PASS" and len(original["cases"])==12,"original twelve actual cases incomplete")
        report["original_twelve_actual_cases"]=original["cases"]
        root_reader=module(folder/"read_root.py","effects_original_root_reader")
        parent_reader=module(folder/"read_parent.py","effects_original_parent_reader")
        worker_reader=module(folder/"read_worker.py","effects_original_worker_reader")
        trace=module(context.root/"authoring/ssh_original_group/qualify.py","effects_original_trace_reader")
        regression=[]
        for label,exe,reader in (("worker","unbound-worker-fixture",worker_reader),("parent","unbound-parent-fixture",parent_reader)):
            area=context.args.output/("effects-unbound-"+label);area.mkdir()
            argv=["/usr/bin/strace","-f","-s","300","-o",str(area/"native.trace"),"-e",
                "trace=clone,clone3,execve,exit,exit_group,rt_sigprocmask,futex,eventfd2,mmap,mprotect,munmap,close,openat,fstat,readlinkat,getrandom,mkdirat,newfstatat,unlinkat",
                str(build/exe),str(area)]
            before=time.monotonic_ns();r=subprocess.run(argv,capture_output=True,timeout=60,umask=0o022)
            put(area/"stdout",r.stdout);put(area/"stderr",r.stderr)
            require(r.returncode==0 and not r.stderr,"unchanged original unbound domain failed: "+label)
            observed=json.loads(r.stdout)
            result=reader.inspect(context,area,driver,root_reader,trace,observed)
            regression.append(dict(domain=label,argv=argv,exit_code=r.returncode,timeout_seconds=60,
                elapsed_ns=time.monotonic_ns()-before,stdout=pin(r.stdout),stderr=pin(r.stderr),readback=result))
        report["original_unbound_regressions"]=regression
        report["stages"].append(context.invoke(GENERATED,"effects-native",
            ["--runtime",context.root,"--build",build,"--output",context.args.output/"effects-native"]))
        reader=module(folder/"read_effects.py","complete_owned_master_effect_readback")
        report["readback"]=reader.inspect(context,context.args.output/"effects-native",driver,root_reader,parent_reader,
            context.program(ORIGINAL,builder=False))
        context.recheck()
        report.update(status="CURRENT_OWNED_MASTER_EFFECTS_NATIVE_PASS",actual_fresh_current_images=5,
            original_twelve_actual_cases_preserved=True,owned_worker_nine_actual_cases_qualified=True,
            complete_buffers_terminal_reread=True,physical_worker_effects_qualified=True)
    except BaseException:
        report["error"]=traceback.format_exc();raise
    finally:
        report["elapsed_ns"]=time.monotonic_ns()-started;report["source_transformations"]=context.relations
        put(context.args.output/"EFFECTS_QUALIFICATION.json",report)
        print(json.dumps(dict(status=report["status"],output=str(context.args.output))),flush=True)
if __name__=="__main__":
    os.umask(0o022);main()
