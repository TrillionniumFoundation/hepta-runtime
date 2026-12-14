#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify complete retained-root custody through the original owned worker."""
import ctypes,hashlib,json,os,subprocess,time,traceback,types
from pathlib import Path
PRIOR=dict(bytes=14819,sha256="b1e99ea63f76e60333a25d779146982396903266b8b2fdde38008e560b27725c")
EXTRA=("custody.S","custody.h","custody_worker.S","custody_parent.S","derive_custody.py",
    "derive_custody_fixture.py","read_custody.py","qualify_custody.py","CUSTODY_OWNER.md")
RUNTIME_INPUTS=tuple("authoring/ssh_master_lifecycle/"+n for n in (
    "author_custody.py","root_custody.pseudo","root_custody.hepta","root_custody_composition.json"))
GENERATED="independent-owned-master-custody-twelve"
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def module(path,name,raw=None):
    raw=path.read_bytes() if raw is None else raw;m=types.ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__);return m
def construct(context,prior_build,folder,driver,sources):
    read,put,require=driver.read,driver.put,driver.require
    for name in RUNTIME_INPUTS:
        require(name not in context.sources,"custody input is already captured by another component")
        context.source_identity[name]=driver.git_file(context.root,context.args.runtime_commit,name)
        context.sources[name]=read(context.root/name)
    metadata=json.loads(context.sources[RUNTIME_INPUTS[-1]])
    require(metadata["schema"]=="hepta.runtime.root-custody-author.v1"
        and metadata["source"]==pin(context.sources[RUNTIME_INPUTS[-2]]),"custody HIA author relation differs")
    manifest=context.compiler.compile("current-root-retained-custody",context.root/RUNTIME_INPUTS[-2],
        standalone=None,buffer_profile="standard")
    context.manifests["custody"]=manifest;context.members["custody"]=context.compiler.manifests[str(manifest)]
    area=context.args.output/"custody-build";area.mkdir()
    author=module(folder/"derive_custody.py","complete_original_custody_author",sources["derive_custody.py"])
    values,relation=author.derive(context.root,folder);cases,case_relation=author.cases(context.root,folder)
    private=module(folder/"derive_custody_fixture.py","complete_original_custody_fixture",sources["derive_custody_fixture.py"])
    fixture,fixture_relation=private.derive(folder)
    values["custody_fixture.c"]=fixture;values["qualify_custody_cases.py"]=cases
    reader=module(folder/"read_custody.py","root_custody_source_reader",sources["read_custody.py"])
    _,reader_source,reader_relation=reader.parent_reader(folder)
    values["custody_parent_reader.py"]=reader_source
    for name,body in values.items():put(area/name,body)
    for name,body in [("CUSTODY_SOURCE_RELATION.json",relation),("CUSTODY_CASE_RELATION.json",case_relation),
        ("FIXTURE_SOURCE_RELATION.json",fixture_relation),("PARENT_READER_RELATION.json",reader_relation)]:
        put(area/name,body)
    copied=("root.o","image.o","root.bin","dependencies.o","master.bin","wire.bin","control.bin","group.bin",
        "group-image.o","worker_observer_fixture.o","worker_fixture.c","parent_fixture.c")
    for name in copied:put(area/name,read(prior_build/name))
    for name in ("custody.h","effects.h","root.h","worker.h","parent.h"):put(area/name,sources[name])
    actual=json.loads(read(manifest));image=read(manifest.parent/actual["image"])
    require(pin(image)==context.members["custody"]["image"],"fresh custody image changed")
    put(area/"custody.bin",image)
    put(area/"custody-image.S",b'.intel_syntax noprefix\n.section .text\n.balign 16\n.global ssh_root_custody_hia\n.type ssh_root_custody_hia,@function\nssh_root_custody_hia:\n.incbin "custody.bin"\n.size ssh_root_custody_hia,.-ssh_root_custody_hia\n.section .note.GNU-stack,"",@progbits\n')
    names=("master-effects","effect-parent","effect-group","effect-worker","root-custody","custody-image")
    commands=[["as","--64","--fatal-warnings","-o",n+".o",n+".S"] for n in names]
    commands.append(["ld","-shared","-nostdlib","--no-undefined","--fatal-warnings","--build-id=none",
        "-Bsymbolic-functions","-z","noexecstack","-z","text","-o","root-custody.so",
        *(n+".o" for n in names),"root.o","image.o","dependencies.o","group-image.o"])
    for source,target in (("custody_fixture.c","master-owner"),("worker_fixture.c","unbound-worker-fixture"),
                           ("parent_fixture.c","unbound-parent-fixture")):
        commands.append(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fno-stack-protector","-no-pie",
            source,"worker_observer_fixture.o","-L.","-Wl,-rpath,$ORIGIN","-Wl,--build-id=none",
            "-Wl,--fatal-warnings","-Wl,-z,noexecstack","-l:root-custody.so","-o",target])
    gates={"undefined":["nm","--undefined-only","root-custody.so"],"dynamic":["readelf","-dW","root-custody.so"],
        "relocations":["readelf","-rW","root-custody.so"],"segments":["readelf","-lW","root-custody.so"],
        "exports":["nm","--defined-only","--extern-only","--format=posix","root-custody.so"]}
    logs=[]
    def run(argv,label):
        r=subprocess.run(argv,cwd=area,capture_output=True,timeout=60)
        put(area/(label+".stdout"),r.stdout);put(area/(label+".stderr"),r.stderr)
        logs.append(dict(argv=argv,exit_code=r.returncode,timeout_seconds=60,stdout=pin(r.stdout),stderr=pin(r.stderr)))
        require(r.returncode==0 and not r.stderr,"custody native construction refused: "+repr(argv))
        return r.stdout
    for index,argv in enumerate(commands):run(argv,"command-"+str(index))
    observed={n:run(argv,"gate-"+n) for n,argv in gates.items()}
    require(not observed["undefined"] and b"NEEDED" not in observed["dynamic"] and b"TEXTREL" not in observed["dynamic"],
        "custody runtime imports an external implementation or text patch")
    require(b"R_X86_64" not in observed["relocations"] and b"RWE" not in observed["segments"],
        "custody runtime retains a dynamic relocation or writable executable segment")
    exports={}
    for line in observed["exports"].decode().splitlines():
        name,kind,*_tail=line.split();require(name not in exports and kind=="T","custody export is mutable or ambiguous")
        exports[name]=kind
    old=json.loads(read(prior_build/"BUILD.json"))
    expected=set(old["exports"])|{"ssh_root_custody_"+n for n in ("init","accept","verify","view","hia")}
    expected|={"ssh_root_worker_transfer_custody","ssh_master_root_transfer_custody"}
    require(set(exports)==expected,"custody export set differs")
    symbols={"root":"ssh_root_hia","master":"ssh_master_owner_hia","wire":"ssh_master_wire_hia",
        "control":"ssh_master_control_hia","group":"ssh_original_group_hia","custody":"ssh_root_custody_hia"}
    library=ctypes.CDLL(str(area/"root-custody.so"),mode=os.RTLD_LOCAL|os.RTLD_NOW)
    for name,symbol in symbols.items():
        raw=read(area/(name+".bin"));require(pin(raw)==context.members[name]["image"],"linked input differs: "+name)
        require(ctypes.string_at(ctypes.cast(getattr(library,symbol),ctypes.c_void_p).value,len(raw))==raw,
            "actual linked RX differs from fresh image: "+name)
        with context.compiler.open_module(context.manifests[name]) as admitted:
            require(ctypes.string_at(admitted._address,admitted._size)==raw,"actual current module RX differs")
    report=dict(schema="hepta.runtime.current-root-custody-build.v1",status="PASS",
        runtime=context.compiler.runtime_tuple,compiler=context.compiler.identity,qualification_author=context.author,
        source={n:pin(sources[n]) for n in EXTRA},new_runtime_inputs={n:context.source_identity[n] for n in RUNTIME_INPUTS},
        prior_same_run_build=pin(read(prior_build/"BUILD.json")),
        same_run_fresh_objects={n:pin(read(prior_build/n)) for n in copied},members=context.members,
        commands=logs,exports=exports,runtime_object=pin(read(area/"root-custody.so")),executable=pin(read(area/"master-owner")),
        native_source_relation=relation,original_case_relation=case_relation,fixture_source_relation=fixture_relation,
        parent_reader_source_relation=reader_relation,actual_fresh_current_images=6,
        runtime_c_required=False,runtime_libc_required=False,mutable_global_storage=False,
        original_root_policy_and_workspaces_unchanged=True,actual_native_qualified=False,
        retained_root_error_custody_qualified=False,complete_master_async_integrated=False,
        public_hub_integrated=False,production_activated=False)
    put(area/"BUILD.json",report);context.register_build(area)
    return area
def main():
    folder=Path(__file__).resolve(strict=True).parent;raw=(folder/"qualify_effects.py").read_bytes()
    assert pin(raw)==PRIOR
    effects=module(folder/"qualify_effects.py","complete_prior_owned_effects_qualification",raw)
    original_extra=effects.EXTRA;effects.EXTRA=(*effects.EXTRA,*EXTRA)
    assert len(effects.EXTRA)==len(set(effects.EXTRA))
    old_construct=effects.construct;captured={}
    def capture(context,parent_build,worker_build,folder,driver,sources):
        prior=old_construct(context,parent_build,worker_build,folder,driver,sources)
        captured.update(context=context,driver=driver,prior=prior,sources=sources)
        return prior
    effects.construct=capture
    # Every original stage, inner limit and native domain executes unchanged.
    effects.main()
    context,driver,prior,sources=(captured[n] for n in ("context","driver","prior","sources"))
    read,put,require=driver.read,driver.put,driver.require
    before=read(context.args.output/"EFFECTS_QUALIFICATION.json")
    require(json.loads(before)["status"]=="CURRENT_OWNED_MASTER_EFFECTS_NATIVE_PASS","complete prior owned domain failed")
    report=dict(schema="hepta.runtime.current-retained-root-custody-qualification.v1",status="INCOMPLETE",
        runtime=context.compiler.runtime_tuple,compiler=context.compiler.identity,qualification_author=context.author,
        complete_prior_effects_qualification=pin(before),complete_original_effects_program=PRIOR,
        original_metadata_capture_extension=list(EXTRA),original_effects_metadata_inputs=list(original_extra),
        original_effects_program_body_changed=False,retained_root_error_custody_qualified=False,
        complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    started=time.monotonic_ns()
    try:
        build=construct(context,prior,folder,driver,sources);report["construction"]=pin(read(build/"BUILD.json"))
        previous=context.program
        def program(relative,builder=False):
            if relative!=GENERATED:return previous(relative,builder=builder)
            require(not builder,"custody case program cannot construct an image")
            path=build/"qualify_custody_cases.py";raw=read(path)
            relation=json.loads(read(build/"CUSTODY_CASE_RELATION.json"))
            require(pin(raw)==relation["derived"],"complete original case derivative changed")
            m=types.ModuleType("custody_complete_original_twelve");m.__file__=str(path)
            m.GENERATED_PROGRAM_SHA256=pin(raw)["sha256"]
            exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__)
            context.relations[relative]=relation;return m
        context.program=program
        root_reader=module(folder/"read_root.py","custody_original_root_reader")
        parent_reader=module(folder/"read_parent.py","custody_original_parent_reader")
        worker_reader=module(folder/"read_worker.py","custody_original_worker_reader")
        trace=module(context.root/"authoring/ssh_original_group/qualify.py","custody_original_trace_reader")
        regressions=[]
        for label,exe,reader in (("worker","unbound-worker-fixture",worker_reader),("parent","unbound-parent-fixture",parent_reader)):
            area=context.args.output/("custody-unbound-"+label);area.mkdir()
            argv=["/usr/bin/strace","-f","-s","300","-o",str(area/"native.trace"),"-e",
                "trace=clone,clone3,execve,exit,exit_group,rt_sigprocmask,futex,eventfd2,mmap,mprotect,munmap,close,openat,fstat,readlinkat,getrandom,mkdirat,newfstatat,unlinkat",
                str(build/exe),str(area)]
            start=time.monotonic_ns();r=subprocess.run(argv,capture_output=True,timeout=60,umask=0o022)
            put(area/"stdout",r.stdout);put(area/"stderr",r.stderr)
            require(r.returncode==0 and not r.stderr,"custody extended original unbound domain failed: "+label)
            observed=json.loads(r.stdout);result=reader.inspect(context,area,driver,root_reader,trace,observed)
            regressions.append(dict(domain=label,argv=argv,exit_code=r.returncode,timeout_seconds=60,
                elapsed_ns=time.monotonic_ns()-start,stdout=pin(r.stdout),stderr=pin(r.stderr),readback=result))
        report["original_unbound_extended_regressions"]=regressions
        report["stage"]=context.invoke(GENERATED,"custody-native",
            ["--runtime",context.root,"--build",build,"--output",context.args.output/"custody-native"])
        reader=module(folder/"read_custody.py","complete_custody_readback")
        original_trace=context.program("authoring/ssh_master_lifecycle/qualify_owner.py",builder=False)
        report["readback"]=reader.inspect(context,context.args.output/"custody-native",driver,root_reader,parent_reader,original_trace)
        context.recheck()
        require(len(context.compiler.manifests)==6,"actual fresh compilation count differs")
        report.update(status="CURRENT_RETAINED_ROOT_CUSTODY_NATIVE_PASS",actual_fresh_current_images=6,
            source_binding=pin(context.compiler.binding_raw),
            new_runtime_inputs={n:context.source_identity[n] for n in RUNTIME_INPUTS},
            retained_root_error_custody_qualified=True,all_twelve_owned_thread_cases_qualified=True,
            complete_prior_native_domains_preserved=True,complete_buffers_terminal_reread=True)
    except BaseException:
        report["error"]=traceback.format_exc();raise
    finally:
        report["elapsed_ns"]=time.monotonic_ns()-started;report["source_transformations"]=context.relations
        put(context.args.output/"CUSTODY_QUALIFICATION.json",report)
        print(json.dumps(dict(status=report["status"],output=str(context.args.output))),flush=True)
if __name__=="__main__":
    os.umask(0o022);main()
