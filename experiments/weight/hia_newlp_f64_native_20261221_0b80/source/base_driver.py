"""One isolated direct-HIA build and ten frozen support-reachability calls.

The input/expected byte files were independently prepared before compilation.
No model, optimizer, probability normalization, value DP, or fixture generator
is imported by this runner. A failed or incomplete claim is never retried.
"""
from pathlib import Path
import ctypes
import hashlib
import json
import mmap
import os
import resource
import signal
import stat
import struct
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
KEY = "wsp0b80-native-f64-newLP-fixed177-20261221-v2"
TARGET = "hia_residual85_f64_alpha1_v1"
START_CPU, START_WALL = time.process_time_ns(), time.monotonic_ns()
COUNTS = {"assemble_intents":0,"assemble_returns":0,"emit_intents":0,"emit_returns":0,
          "compile_intents":0,"compile_returns":0,"load_intents":0,"load_returns":0,
          "native_intents":0,"native_returns":0,"mmap_created":0,"mmap_closed":0,
          "input_readonly":0,"reference_calls":0,"model_calls":0,"value_DP_calls":0}
ENTRIES = {"assemble":0,"verify":0,"emit":0,"compile":0}
LIMITS = {"assemble":1,"verify":3,"emit":2,"compile":1}
PENDING = None
OUT = None
WRITTEN = 0
EVENTS = 0


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def raw_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()


def read_pin(pin):
    path=Path(pin["path"])
    s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not path.is_symlink(),"ordinary pinned file")
    raw=path.read_bytes()
    after=path.stat()
    need((s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==
         (after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"stable full read")
    need(len(raw)==pin["bytes"] and digest(raw)==pin["sha256"],"input length/SHA "+str(path))
    return raw


def save(name, raw):
    global WRITTEN
    need(OUT is not None and "/" not in name and type(raw) is bytes,"simple output")
    need(len(raw)<=16<<20 and WRITTEN+len(raw)<=512<<20,"bounded evidence")
    fd=os.open(OUT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    WRITTEN+=len(raw)
    need((OUT/name).read_bytes()==raw,"complete output readback")
    return {"bytes":len(raw),"sha256":digest(raw)}


def event(phase, **fields):
    global EVENTS
    raw=raw_json({"ordinal":EVENTS,"phase":phase,"monotonic_ns":time.monotonic_ns(),**fields})
    save("event_%03d.json"%EVENTS,raw)
    EVENTS+=1


def compile_once(p):
    sys.path.insert(0,str(ROOT/"compiler"))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    mapping={(str(ROOT/"compiler/hepta"/f),name):key for f,name,key in (
        ("hia_agent_assembly.py","assemble_program","assemble"),
        ("hia_program.py","verify_program","verify"),
        ("hia_program_native.py","emit_program_machine","emit"),
        ("hia_program_native.py","compile_program_machine","compile"))}
    def observer(frame, ev, arg):
        if ev=="call":
            key=mapping.get((frame.f_code.co_filename,frame.f_code.co_name))
            if key:
                ENTRIES[key]+=1
                need(ENTRIES[key]<=LIMITS[key],"compiler entry cap "+key)
    need(sys.getprofile() is None,"no inherited profiler")
    commands=[]
    sys.setprofile(observer)
    try:
        event("before_assembly")
        COUNTS["assemble_intents"]+=1
        program=assemble_program(read_pin(p["generated_hia"]))
        COUNTS["assemble_returns"]+=1
        save("CORE_PROGRAM.json",program.canonical_bytes)
        COUNTS["emit_intents"]+=1
        image=emit_program_machine(program,foreign_buffer_exports=((TARGET,1<<20),))
        COUNTS["emit_returns"]+=1
        need(list(image.exports)==[TARGET],"only selected foreign-buffer export")
        save("MACHINE_TEXT.bin",image.text_bytes)
        save("MACHINE_OBJECT.o",image.object_bytes)
        save("EMIT.json",raw_json({"implementation_sha256":image.implementation_sha256,
             "exports":list(image.exports),"profile":image.profile,"target":image.target}))
        event("before_compile")
        COUNTS["compile_intents"]+=1
        build=compile_program_machine(image,program=program,output=OUT/"residual.so",
             linker=p["host"]["linker"]["path"],timeout_seconds=20,
             parent_death_guard=True,command_log=commands)
        COUNTS["compile_returns"]+=1
        need(set(build["binary_inventory"]["unresolved_imports"])<={"abort"},
             "only checked-arithmetic trap import")
        need(build["exports"]==[TARGET] and ENTRIES==LIMITS,"exact build/export counts")
        need(len(commands)==2 and all(x["status"]=="completed" and x["returncode"]==0 for x in commands),
             "linker version + one successful link")
        need((OUT/"residual.so").stat().st_size==build["artifact_bytes"] and
             digest((OUT/"residual.so").read_bytes())==build["artifact_sha256"],"exact linked ELF")
        save("BUILD.json",raw_json(build))
        return build
    finally:
        sys.setprofile(None)
        save("COMMANDS.json",raw_json(commands))


def invoke(function, case, ordinal, libc):
    global PENDING
    wire=read_pin(case["wire"])
    expected=read_pin(case["expected"])
    maps=[]
    try:
        pages=[]
        addresses=[]
        for body in (wire,b"\xa5"*len(expected)):
            size=((len(body)+64+4095)//4096)*4096
            mm=mmap.mmap(-1,size,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                         prot=mmap.PROT_READ|mmap.PROT_WRITE)
            maps.append(mm);COUNTS["mmap_created"]+=1
            mm[:]=b"\xcc"*size;mm[32:32+len(body)]=body
            addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(mm)))
            pages.append(mm[:])
        need(addresses[0]+len(maps[0])<=addresses[1] or
             addresses[1]+len(maps[1])<=addresses[0],"nonoverlapping valid mappings")
        need(libc.mprotect(addresses[0],len(maps[0]),mmap.PROT_READ)==0,"readonly input")
        COUNTS["input_readonly"]+=1
        save("%02d.input.page"%ordinal,pages[0])
        save("%02d.output.initial.page"%ordinal,pages[1])
        PENDING={"case":case["name"],"ordinal":ordinal,"returned":False}
        event("before_native",case=case["name"],ordinal_in_cases=ordinal)
        COUNTS["native_intents"]+=1
        c0,w0=time.process_time_ns(),time.monotonic_ns()
        returned=int(function(addresses[0]+32,len(wire),addresses[1]+32,len(expected)))
        wall_ns=time.monotonic_ns()-w0;cpu_ns=time.process_time_ns()-c0
        COUNTS["native_returns"]+=1;PENDING["returned"]=True
        after_in,after_out=maps[0][:],maps[1][:]
        save("%02d.input.after.page"%ordinal,after_in)
        save("%02d.output.actual.page"%ordinal,after_out)
        desired=pages[1][:32]+expected+pages[1][32+len(expected):]
        record={"name":case["name"],"ordinal":ordinal,"returned_u64":returned,
                "expected_status":case["status"],"high32":returned>>32,
                "whole_input_unchanged":after_in==pages[0],
                "whole_output_equals_expected":after_out==desired,
                "native_call_CPU_ns":cpu_ns,"native_call_wall_ns":wall_ns,
                "input_bytes":len(wire),"output_bytes":len(expected)}
        record["passed"]=(returned==case["status"] and record["high32"]==0 and
                          record["whole_input_unchanged"] and record["whole_output_equals_expected"])
        if returned==0:
            header=struct.unpack_from("<8Q",after_out,32)
            record.update(reachable_count=header[4],changed_reachable_count=header[5],first_changed=header[6])
        save("%02d.CALL.json"%ordinal,raw_json(record))
        event("after_native",case=case["name"],passed=record["passed"])
        need(record["passed"],"exact native/BFS/canary comparison "+case["name"])
        PENDING=None
        return record
    finally:
        for mm in reversed(maps):
            mm.close();COUNTS["mmap_closed"]+=1


def main(protocol_sha):
    global OUT
    raw=(ROOT/"PROTOCOL.json").read_bytes()
    need(digest(raw)==protocol_sha,"explicit frozen protocol")
    p=json.loads(raw)
    need(p["key"]==KEY and p["target"]==TARGET,"unique exact operation")
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"isolated interpreter")
    need(str(Path(sys.executable).resolve())==p["host"]["python"]["path"],"pinned interpreter")
    need(os.uname().machine=="x86_64" and sys.byteorder=="little" and mmap.PAGESIZE==4096,
         "qualified host ABI")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"no alternate backend owners")
    for pin in p["inputs"]:read_pin(pin)
    claim=ROOT/"CLAIM.json"
    need(not claim.exists(),"new operation never retried")
    out=Path(p["output_root"])
    need(not out.exists() and os.statvfs(out.parent).f_bavail*os.statvfs(out.parent).f_frsize>=64<<20,
         "new isolated output with space")
    fd=os.open(claim,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw_json({"key":KEY,"protocol_sha256":protocol_sha,"pid":os.getpid(),
                              "automatic_retry":False}));stream.flush();os.fsync(stream.fileno())
    out.mkdir(mode=0o700);OUT=out
    resource.setrlimit(resource.RLIMIT_CPU,(50,55))
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(8<<20,8<<20))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{p["cpu"]});os.setpriority(os.PRIO_PROCESS,0,15)
    signal.alarm(60)
    result={"schema":"hepta.hia.support-reach.actual.v1","key":KEY,"passed":False,
            "protocol_sha256":protocol_sha,"automatic_retry":False,"calls":[]}
    try:
        event("inputs_checked",pins=len(p["inputs"]))
        c0,w0=time.process_time_ns(),time.monotonic_ns()
        build=compile_once(p)
        result["build_CPU_ns"]=time.process_time_ns()-c0
        result["build_wall_ns"]=time.monotonic_ns()-w0
        event("before_load")
        COUNTS["load_intents"]+=1
        library=ctypes.CDLL(str(OUT/"residual.so"),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        COUNTS["load_returns"]+=1
        function=getattr(library,TARGET)
        function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
        function.restype=ctypes.c_uint64
        libc=ctypes.CDLL(None)
        libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        libc.mprotect.restype=ctypes.c_int
        cases=json.loads(read_pin(p["cases"]))
        need(len(cases)==10,"fixed ten cases")
        for i,case in enumerate(cases):result["calls"].append(invoke(function,case,i,libc))
        for pin in p["inputs"]:read_pin(pin)
        need(COUNTS["native_returns"]==10 and COUNTS["mmap_created"]==COUNTS["mmap_closed"]==20,
             "all calls and mappings complete")
        result.update(passed=True,ELF_sha256=build["artifact_sha256"],ELF_bytes=build["artifact_bytes"],
                      compiler_implementation_sha256=build["implementation_sha256"])
    except BaseException as exc:
        result.update(error=repr(exc),traceback=traceback.format_exc())
    finally:
        signal.alarm(0)
        result.update(counters=dict(COUNTS),compiler_entries=dict(ENTRIES),pending=PENDING,
                      own_CPU_ns=time.process_time_ns()-START_CPU,
                      own_wall_ns=time.monotonic_ns()-START_WALL,
                      child_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+
                        resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
                      peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      full_planner_qualified=False,model_quality_improved=False,
                      live_MCP_deployed=False,production_admission=False)
        event("complete",passed=result["passed"])
        save("RESULT.json",raw_json(result))
        manifest=[]
        for file in sorted(OUT.iterdir()):
            need(file.is_file() and not file.is_symlink(),"complete flat artifact set")
            raw=file.read_bytes();manifest.append({"name":file.name,"bytes":len(raw),"sha256":digest(raw)})
        save("MANIFEST.json",raw_json({"files":manifest,"bytes":sum(x["bytes"] for x in manifest)}))
        print(json.dumps({"key":KEY,"passed":result["passed"],"native_returns":COUNTS["native_returns"],
                          "result_sha256":digest((OUT/"RESULT.json").read_bytes()),"output_root":str(OUT)},sort_keys=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    need(len(sys.argv)==2,"exact protocol digest")
    raise SystemExit(main(sys.argv[1]))
