"""Counted isolated native build helpers; no policy or evaluator calls."""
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
KEY = "wsp0b80-native-semantic-A-qswap-fixed177-20261221-v2"
TARGET = "hia_endpoint_label_qswap_v1"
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
        build=compile_program_machine(image,program=program,output=OUT/"endpoint_swap.so",
             linker=p["host"]["linker"]["path"],timeout_seconds=20,
             parent_death_guard=True,command_log=commands)
        COUNTS["compile_returns"]+=1
        need(set(build["binary_inventory"]["unresolved_imports"])<={"abort"},
             "only checked-arithmetic trap import")
        need(build["exports"]==[TARGET] and ENTRIES==LIMITS,"exact build/export counts")
        need(len(commands)==2 and all(x["status"]=="completed" and x["returncode"]==0 for x in commands),
             "linker version + one successful link")
        need((OUT/"endpoint_swap.so").stat().st_size==build["artifact_bytes"] and
             digest((OUT/"endpoint_swap.so").read_bytes())==build["artifact_sha256"],"exact linked ELF")
        save("BUILD.json",raw_json(build))
        return build
    finally:
        sys.setprofile(None)
        save("COMMANDS.json",raw_json(commands))

