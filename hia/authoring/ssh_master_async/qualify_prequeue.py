#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify actual HIA pre-admission cancellation and original accepted custody."""
import ctypes,hashlib,json,os,subprocess,time,traceback,types
from pathlib import Path
PRIOR=dict(bytes=14476,sha256="e5a669749d8c5f49270baa7aebc21134b95b7d584e3d1e336bc2ef46b9962e50")
EXTRA=("prequeue_parent.S","prequeue.h","derive_prequeue.py","prequeue_fixture_extra.c",
    "derive_prequeue_fixture.py","prequeue_case_extra.py","derive_prequeue_cases.py",
    "read_prequeue.py","qualify_prequeue.py","PREQUEUE_OWNER.md")
RUNTIME_INPUTS=tuple("authoring/ssh_master_lifecycle/"+n for n in (
    "author_prequeue.py","master_prequeue.pseudo","master_prequeue.hepta","master_prequeue_composition.json",
    "author_prequeue_custody.py","prequeue_custody.pseudo","prequeue_custody.hepta","prequeue_custody_composition.json"))
GENERATED_ORIGINAL="independent-owned-master-prequeue-twelve"
GENERATED_ADDITIONAL="independent-owned-master-prequeue-thirtytwo"
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def module(path,name,raw=None):
    raw=path.read_bytes() if raw is None else raw;m=types.ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__);return m
def construct(context,prior_build,folder,driver,sources):
    read,put,require=driver.read,driver.put,driver.require
    for name in RUNTIME_INPUTS:
        require(name not in context.sources,"prequeue input already captured")
        context.source_identity[name]=driver.git_file(context.root,context.args.runtime_commit,name)
        context.sources[name]=read(context.root/name)
    for key,source,index in (("prequeue","master_prequeue",0),("prequeue_custody","prequeue_custody",4)):
        meta=json.loads(context.sources[RUNTIME_INPUTS[index+3]])
        require(meta["source"]==pin(context.sources[RUNTIME_INPUTS[index+2]]),"prequeue authored source relation differs")
        manifest=context.compiler.compile("current-"+source,context.root/RUNTIME_INPUTS[index+2],
            standalone=None,buffer_profile="standard")
        context.manifests[key]=manifest;context.members[key]=context.compiler.manifests[str(manifest)]
    area=context.args.output/"prequeue-build";area.mkdir()
    author=module(folder/"derive_prequeue.py","prequeue_complete_native_author",sources["derive_prequeue.py"])
    values,relation=author.derive(context.root,folder)
    private=module(folder/"derive_prequeue_fixture.py","prequeue_complete_private_author",sources["derive_prequeue_fixture.py"])
    fixture,fixture_relation=private.derive(folder);values["prequeue_fixture.c"]=fixture
    case_author=module(folder/"derive_prequeue_cases.py","prequeue_complete_case_author",sources["derive_prequeue_cases.py"])
    cases,case_relation=case_author.derive(context.root,folder);values.update(cases)
    reader=module(folder/"read_prequeue.py","prequeue_complete_reader_author",sources["read_prequeue.py"])
    _,parent_reader_source,parent_reader_relation=reader.parent_reader(folder)
    _,custody_reader_source,custody_reader_relation=reader.custody_functions(folder)
    values["prequeue_parent_reader.py"]=parent_reader_source
    values["prequeue_custody_reader.py"]=custody_reader_source
    for name,body in values.items():put(area/name,body)
    for name,body in (("PREQUEUE_SOURCE_RELATION.json",relation),("PREQUEUE_CASE_RELATION.json",case_relation),
        ("PREQUEUE_FIXTURE_RELATION.json",fixture_relation),("PREQUEUE_PARENT_READER_RELATION.json",parent_reader_relation),
        ("PREQUEUE_CUSTODY_READER_RELATION.json",custody_reader_relation)):put(area/name,body)
    copied=("root.o","image.o","root.bin","wire.bin","control.bin","group.bin","group-image.o",
        "worker_observer_fixture.o","worker_fixture.c","parent_fixture.c")
    for name in copied:put(area/name,read(prior_build/name))
    for name in ("prequeue.h","custody.h","effects.h","root.h","worker.h","parent.h"):put(area/name,sources[name])
    for name,key in (("master","prequeue"),("custody","prequeue_custody")):
        manifest=context.manifests[key];actual=json.loads(read(manifest))
        image=read(manifest.parent/actual["image"])
        require(pin(image)==context.members[key]["image"],"fresh prequeue image changed")
        put(area/(name+".bin"),image)
    def image_source(rows):
        parts=[".intel_syntax noprefix\n.section .text\n"]
        for name,symbol in rows:
            parts.append(".balign 16\n.global "+symbol+"\n.type "+symbol+",@function\n"+symbol+':\n.incbin "'+name+'.bin"\n.size '+symbol+",.-"+symbol+"\n")
        parts.append('.section .note.GNU-stack,"",@progbits\n')
        return "".join(parts).encode()
    put(area/"dependencies.S",image_source((("master","ssh_master_owner_hia"),("wire","ssh_master_wire_hia"),("control","ssh_master_control_hia"))))
    put(area/"custody-image.S",image_source((("custody","ssh_root_custody_hia"),)))
    names=("master-effects","effect-parent","effect-group","effect-worker","root-custody","custody-image","dependencies")
    commands=[["as","--64","--fatal-warnings","-o",n+".o",n+".S"] for n in names]
    commands.append(["ld","-shared","-nostdlib","--no-undefined","--fatal-warnings","--build-id=none",
        "-Bsymbolic-functions","-z","noexecstack","-z","text","-o","master-prequeue.so",
        *(n+".o" for n in names),"root.o","image.o","group-image.o"])
    for source,target in (("prequeue_fixture.c","master-owner"),("worker_fixture.c","unbound-worker-fixture"),
                          ("parent_fixture.c","unbound-parent-fixture")):
        commands.append(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fno-stack-protector","-no-pie","-pthread",
            source,"worker_observer_fixture.o","-L.","-Wl,-rpath,$ORIGIN","-Wl,--build-id=none",
            "-Wl,--fatal-warnings","-Wl,-z,noexecstack","-l:master-prequeue.so","-o",target])
    gates={"undefined":["nm","--undefined-only","master-prequeue.so"],"dynamic":["readelf","-dW","master-prequeue.so"],
        "relocations":["readelf","-rW","master-prequeue.so"],"segments":["readelf","-lW","master-prequeue.so"],
        "exports":["nm","--defined-only","--extern-only","--format=posix","master-prequeue.so"]}
    logs=[]
    def run(argv,label):
        r=subprocess.run(argv,cwd=area,capture_output=True,timeout=60)
        put(area/(label+".stdout"),r.stdout);put(area/(label+".stderr"),r.stderr)
        logs.append(dict(argv=argv,exit_code=r.returncode,timeout_seconds=60,stdout=pin(r.stdout),stderr=pin(r.stderr)))
        require(r.returncode==0 and not r.stderr,"prequeue construction refused: "+repr(argv))
        return r.stdout
    for i,argv in enumerate(commands):run(argv,"command-"+str(i))
    observed={n:run(argv,"gate-"+n) for n,argv in gates.items()}
    require(not observed["undefined"] and b"NEEDED" not in observed["dynamic"] and b"TEXTREL" not in observed["dynamic"],
        "prequeue runtime imports or patches an external implementation")
    require(b"R_X86_64" not in observed["relocations"] and b"RWE" not in observed["segments"],
        "prequeue runtime dynamic relocation or writable executable segment")
    exports={}
    for line in observed["exports"].decode().splitlines():
        name,kind,*tail=line.split();require(name not in exports and kind=="T","prequeue export is mutable or ambiguous");exports[name]=kind
    old=json.loads(read(prior_build/"BUILD.json"))
    expected=set(old["exports"])|{"ssh_master_prequeue_enable","ssh_master_prequeue_view",
        "ssh_master_root_bound_queue","ssh_master_root_prequeue_admit"}
    require(set(exports)==expected,"prequeue export set differs")
    linked={"root":("root","ssh_root_hia"),"master":("prequeue","ssh_master_owner_hia"),
        "wire":("wire","ssh_master_wire_hia"),"control":("control","ssh_master_control_hia"),
        "group":("group","ssh_original_group_hia"),"custody":("prequeue_custody","ssh_root_custody_hia")}
    library=ctypes.CDLL(str(area/"master-prequeue.so"),mode=os.RTLD_LOCAL|os.RTLD_NOW)
    for name,(key,symbol) in linked.items():
        raw=read(area/(name+".bin"));require(pin(raw)==context.members[key]["image"],"linked prequeue input differs")
        require(ctypes.string_at(ctypes.cast(getattr(library,symbol),ctypes.c_void_p).value,len(raw))==raw,
            "linked RX differs from actual fresh image: "+key)
        with context.compiler.open_module(context.manifests[key]) as admitted:
            require(ctypes.string_at(admitted._address,admitted._size)==raw,"actual current admitted RX differs")
    report=dict(schema="hepta.runtime.current-prequeue-build.v1",status="PASS",
        runtime=context.compiler.runtime_tuple,compiler=context.compiler.identity,qualification_author=context.author,
        source={n:pin(sources[n]) for n in EXTRA},new_runtime_inputs={n:context.source_identity[n] for n in RUNTIME_INPUTS},
        prior_same_run_build=pin(read(prior_build/"BUILD.json")),
        same_run_fresh_objects={n:pin(read(prior_build/n)) for n in copied},members=context.members,
        linked_current_images=linked,commands=logs,exports=exports,runtime_object=pin(read(area/"master-prequeue.so")),
        executable=pin(read(area/"master-owner")),native_source_relation=relation,
        original_and_additional_case_relation=case_relation,fixture_source_relation=fixture_relation,
        parent_reader_relation=parent_reader_relation,custody_reader_relation=custody_reader_relation,
        actual_fresh_current_images=8,runtime_c_required=False,runtime_libc_required=False,
        mutable_global_storage=False,actual_native_qualified=False,prequeue_cancellation_qualified=False,
        complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    put(area/"BUILD.json",report);context.register_build(area);return area
def main():
    folder=Path(__file__).resolve(strict=True).parent;raw=(folder/"qualify_custody.py").read_bytes();assert pin(raw)==PRIOR
    custody=module(folder/"qualify_custody.py","complete_prior_custody_qualification",raw)
    original_extra=custody.EXTRA;custody.EXTRA=(*custody.EXTRA,*EXTRA);assert len(custody.EXTRA)==len(set(custody.EXTRA))
    old_construct=custody.construct;captured={}
    def capture(context,prior,folder,driver,sources):
        result=old_construct(context,prior,folder,driver,sources)
        captured.update(context=context,prior=result,driver=driver,sources=sources);return result
    custody.construct=capture
    # Original six fresh images and every original execution/refusal/reader
    # domain run under their existing limits with complete source identity.
    custody.main()
    context,prior,driver,sources=(captured[n] for n in ("context","prior","driver","sources"))
    read,put,require=driver.read,driver.put,driver.require
    before=read(context.args.output/"CUSTODY_QUALIFICATION.json")
    require(json.loads(before)["status"]=="CURRENT_RETAINED_ROOT_CUSTODY_NATIVE_PASS","complete prior custody failed")
    report=dict(schema="hepta.runtime.current-prequeue-qualification.v1",status="INCOMPLETE",
        runtime=context.compiler.runtime_tuple,compiler=context.compiler.identity,qualification_author=context.author,
        complete_prior_custody_qualification=pin(before),complete_original_custody_program=PRIOR,
        original_metadata_capture_extension=list(EXTRA),original_custody_metadata_inputs=list(original_extra),
        original_custody_program_body_changed=False,prequeue_cancellation_qualified=False,
        complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    started=time.monotonic_ns()
    try:
        build=construct(context,prior,folder,driver,sources);report["construction"]=pin(read(build/"BUILD.json"))
        previous=context.program
        def program(relative,builder=False):
            names={GENERATED_ORIGINAL:("qualify_prequeue_original.py","original_twelve_program"),
                GENERATED_ADDITIONAL:("qualify_prequeue_cases.py","additional_program")}
            if relative not in names:return previous(relative,builder=builder)
            require(not builder,"private prequeue cases cannot construct images")
            filename,key=names[relative];path=build/filename;raw=read(path)
            relation=json.loads(read(build/"PREQUEUE_CASE_RELATION.json"));require(pin(raw)==relation[key],"prequeue cases changed")
            m=types.ModuleType("prequeue_current_"+key);m.__file__=str(path);m.GENERATED_PROGRAM_SHA256=pin(raw)["sha256"]
            exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__)
            context.relations[relative]=relation;return m
        context.program=program
        root_reader=module(folder/"read_root.py","prequeue_original_root_reader")
        parent_reader=module(folder/"read_parent.py","prequeue_original_parent_reader")
        worker_reader=module(folder/"read_worker.py","prequeue_original_worker_reader")
        trace=module(context.root/"authoring/ssh_original_group/qualify.py","prequeue_original_trace_reader")
        regressions=[]
        for label,exe,reader in (("worker","unbound-worker-fixture",worker_reader),("parent","unbound-parent-fixture",parent_reader)):
            area=context.args.output/("prequeue-unbound-"+label);area.mkdir()
            argv=["/usr/bin/strace","-f","-s","300","-o",str(area/"native.trace"),"-e",
                "trace=clone,clone3,execve,exit,exit_group,rt_sigprocmask,futex,eventfd2,mmap,mprotect,munmap,close,openat,fstat,readlinkat,getrandom,mkdirat,newfstatat,unlinkat",
                str(build/exe),str(area)]
            start=time.monotonic_ns();r=subprocess.run(argv,capture_output=True,timeout=60,umask=0o022)
            put(area/"stdout",r.stdout);put(area/"stderr",r.stderr)
            require(r.returncode==0 and not r.stderr,"prequeue extended original unbound domain failed: "+label)
            result=reader.inspect(context,area,driver,root_reader,trace,json.loads(r.stdout))
            regressions.append(dict(domain=label,argv=argv,exit_code=r.returncode,timeout_seconds=60,
                elapsed_ns=time.monotonic_ns()-start,stdout=pin(r.stdout),stderr=pin(r.stderr),readback=result))
        report["original_unbound_extended_regressions"]=regressions
        reader=module(folder/"read_prequeue.py","prequeue_actual_complete_readback")
        original_trace=context.program("authoring/ssh_master_lifecycle/qualify_owner.py",builder=False)
        report["original_stage"]=context.invoke(GENERATED_ORIGINAL,"prequeue-original-twelve",
            ["--runtime",context.root,"--build",build,"--output",context.args.output/"prequeue-original-twelve"])
        report["original_readback"]=reader.inspect_original(context,context.args.output/"prequeue-original-twelve",
            driver,root_reader,parent_reader,original_trace)
        report["additional_stage"]=context.invoke(GENERATED_ADDITIONAL,"prequeue-additional",
            ["--runtime",context.root,"--build",build,"--output",context.args.output/"prequeue-additional"])
        case_program=context.program(GENERATED_ADDITIONAL,builder=False)
        report["additional_readback"]=reader.inspect_additional(context,context.args.output/"prequeue-additional",
            driver,root_reader,parent_reader,original_trace,case_program)
        context.recheck();require(len(context.compiler.manifests)==8,"actual fresh compilation count differs")
        report.update(status="CURRENT_PREQUEUE_NATIVE_PASS",actual_fresh_current_images=8,
            source_binding=pin(context.compiler.binding_raw),
            new_runtime_inputs={n:context.source_identity[n] for n in RUNTIME_INPUTS},
            prequeue_cancellation_qualified=True,retained_no_spawn_root_custody_qualified=True,
            all_original_twelve_and_additional_thirty_two_cases_qualified=True,
            complete_prior_native_domains_preserved=True,complete_buffers_terminal_reread=True)
    except BaseException:
        report["error"]=traceback.format_exc();raise
    finally:
        report["elapsed_ns"]=time.monotonic_ns()-started;report["source_transformations"]=context.relations
        put(context.args.output/"PREQUEUE_QUALIFICATION.json",report)
        print(json.dumps(dict(status=report["status"],output=str(context.args.output))),flush=True)
if __name__=="__main__":
    os.umask(0o022);main()
