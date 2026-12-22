"""Separate once event: bind saved evidence and produce frozen native wire bytes."""
import time
START=time.monotonic()
import fractions
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import signal
import stat
import struct
import sys
import types

ROOT=Path('/home/qian-qi/wsp0b80-hia-b49-scalar-interval-v1')
KEY='wsp0b80-hia-b49-scalar-interval-input-preparation-once-v1'
MODULES=('prep_closed_io','bind_saved_event','independent_reference','fixed_fixtures','prepare_inputs')
RESOURCES=dict(CPU_soft_seconds=15,CPU_hard_seconds=18,active_CPU_seconds=13,
    active_wall_seconds=25,wall_alarm_seconds=28,H_timeout_seconds=30,
    MemoryMax_bytes=536870912,address_space_bytes=536870912,CPUQuota_percent=100,
    cpu_affinity=[0],nice=15,NOFILE=128,per_file_bytes=1048576,
    input_read_and_readback_bytes=16777216,metadata_bytes=2097152,source_bytes=262144,
    saved_report_bytes=8388608,output_including_claim_log_reserve_bytes=4194304,
    terminal_reserve_bytes=262144,log_reserve_bytes=65536,claim_max_bytes=1024)
LOG_BYTES=0


def need(ok,message):
    if not ok:raise ValueError(message)


def encode(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def load_json(raw):
    def pairs(values):
        result={}
        for k,v in values:
            need(k not in result,'unique bootstrap JSON key');result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=pairs,
        parse_constant=lambda _:need(False,'finite bootstrap JSON'))


def emit(value):
    global LOG_BYTES
    raw=encode(value);need(LOG_BYTES+len(raw)<=65536,'complete stdout precharge')
    LOG_BYTES+=len(raw)
    sys.stdout.buffer.write(raw);sys.stdout.flush()


def boot_read(path,cap,pin=None):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<=a.st_size<=cap,'bootstrap file extent')
        parts=[];left=a.st_size+1
        while left:
            part=os.read(fd,min(left,65536))
            if not part:break
            parts.append(part);left-=len(part)
        raw=b''.join(parts)
        fields=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,
                         s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(len(raw)==a.st_size and fields(a)==fields(os.fstat(fd))==fields(Path(path).lstat()),
             'stable complete bootstrap bytes')
        got=dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        if pin is not None:need(got==pin,'exact bootstrap source pin')
        return raw,got
    finally:os.close(fd)


def timeout(signum,frame):
    raise TimeoutError('fixed input preparation resource signal '+str(signum))


def setup():
    resource.setrlimit(resource.RLIMIT_CPU,(15,18))
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1<<20,1<<20))
    resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{0});os.setpriority(os.PRIO_PROCESS,0,15)
    signal.signal(signal.SIGALRM,timeout);signal.signal(signal.SIGXCPU,timeout)
    remaining=28-(time.monotonic()-START);need(remaining>0,'startup inside fixed wall budget')
    signal.setitimer(signal.ITIMER_REAL,remaining)


def module_from_bytes(name,raw,path):
    need(name not in sys.modules,'one exact-source module initialization')
    module=types.ModuleType(name);module.__file__=path;module.__package__=''
    sys.modules[name]=module
    exec(compile(raw,path,'exec'),module.__dict__)
    return module


def resource_pass(observed,io):
    return (observed['own_CPU_seconds']<=15 and observed['wall_seconds']<=28 and
            observed['own_peak_RSS_KiB']<=512*1024 and
            io.write_bytes+LOG_BYTES<=4<<20 and io.read_precharged_bytes<=16<<20)


def main(digest):
    setup()
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
         'fixed -I -S -B interpreter startup')
    need(Path(__file__)==ROOT/'run_input_preparation.py' and
         str(Path(sys.executable).resolve())=='/usr/bin/python3.14' and
         tuple(sys.version_info[:3])==(3,14,4) and os.uname().machine=='x86_64' and
         sys.byteorder=='little' and list(os.sched_getaffinity(0))==[0],
