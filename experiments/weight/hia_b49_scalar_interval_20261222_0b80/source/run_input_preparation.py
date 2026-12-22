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
         'fixed original CPU host interpreter and word ABI')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no inherited backend selector')
    raw,pin=boot_read(ROOT/'INPUT_PREPARATION_PROTOCOL_FROZEN.json',131072)
    need(pin['sha256']==digest,'explicit exact frozen preparation protocol')
    p=load_json(raw)
    need(p['schema']=='hepta.b49-scalar-interval.input-preparation-protocol.v1' and
         p['key']==KEY and p['root']==str(ROOT) and p['resources']==RESOURCES and
         p['status']=='FROZEN_FOR_ONE_REVIEWED_INPUT_PREPARATION' and
         p['input_preparation_authorized'] is True and p['native_execution_authorized'] is False,
         'literal separate input event contract and authorization')
    need(set(p['sources'])==set(MODULES) and len(p['case_reports'])==177 and
         p['expected_support_records']==1236,'fixed closed source and saved axes')
    bootstrap=[dict(pin,kind='metadata',bytes_read=len(raw))];cache={}
    driver=p['driver']
    need(driver['path']==str(ROOT/'run_input_preparation.py'),'fixed driver path')
    _,got=boot_read(driver['path'],65536,driver);bootstrap.append(dict(got,kind='source',bytes_read=got['bytes']))
    for name in MODULES:
        source=p['sources'][name]
        need(source['path']==str(ROOT/(name+'.py')),'fixed source import pathname')
        value,got=boot_read(source['path'],65536,source);cache[name]=value
        bootstrap.append(dict(got,kind='source',bytes_read=len(value)))
    need(sum(x['bytes'] for x in bootstrap)<=256<<10,'complete bootstrap read cap')
    claim=encode(dict(key=KEY,protocol_sha256=digest,pid=os.getpid(),automatic_retry=False,
                      source_verified=True,actual_payload_reads_before_claim=0,native_calls=0))
    need(len(claim)<=1024,'bounded outer once claim')
    fd=os.open(ROOT/'PREPARATION_CLAIM.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(claim)
        while view:
            n=os.write(fd,view);need(n>0,'claim write progress');view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)
    io_module=module_from_bytes('prep_closed_io',cache['prep_closed_io'],p['sources']['prep_closed_io']['path'])
    io=io_module.ClosedIO(p,START,bootstrap,len(claim))
    work={k:0 for k in ('source_event_bind_intents','source_event_bind_returns',
        'fixture_set_intents','fixture_set_returns','synthetic_reference_intents','synthetic_reference_calls',
        'actual_report_read_intents','actual_report_reads','actual_report_json_returns',
        'actual_record_intents','actual_expected_decode_intents','actual_expected_record_decodes',
        'actual_wire_records','actual_interval_solver_calls','new_BFS','new_model_DP_PMF_calls','native_calls')}
    result=dict(schema='hepta.b49-scalar-interval.input-preparation-result.v1',key=KEY,
        protocol_sha256=digest,passed=False,native_calls=0,new_BFS=0,new_model_DP_PMF_calls=0,
        automatic_retry=False,source_module_initializations=1,counters=work,
        counter_scope='helper intents/returns and completed row decodes, not every Fraction operation')
    try:
        loaded={}
        for name in MODULES[1:]:
            io.tick();loaded[name]=module_from_bytes(name,cache[name],p['sources'][name]['path'])
            result['source_module_initializations']+=1
        result.update(loaded['prepare_inputs'].prepare(p,digest,io.read,io.put,io.tick,work))
        io.tick()
    except BaseException as exc:
        result.update(passed=False,error_type=type(exc).__name__,error=str(exc)[:3000])
    result.update(key=KEY,protocol_sha256=digest,
        input_conversion_cost_separate_from_native_event=True,
        completion_requires_H_durable_exit_zero_and_terminal_resource_pass=True,
        observed_before_terminal=io.snapshot())
    ledger=encode(dict(completed_reads=io.reads,scope='before writing read log and terminal artifacts'))
    need(len(ledger)<=128<<10,'bounded complete preparation read ledger')
    io.put('INPUT_READ_LOG.json',ledger,terminal=True)
    raw=encode(result);need(len(raw)<=64<<10,'bounded preparation result')
    result_ref=io.put('RESULT.json',raw,terminal=True)
    raw=encode(io.files.copy());need(len(raw)<=64<<10,'bounded complete preparation manifest')
    manifest=io.put('OUTPUT_MANIFEST.json',raw,terminal=True);io.sync()
    emit(dict(key=KEY,phase='all_artifacts_fsynced',passed=result['passed'],result=result_ref,manifest=manifest))
    observed=io.snapshot()
    terminal=dict(key=KEY,passed=result['passed'],resource_pass=resource_pass(observed,io),
        usage_after_result_fsync_and_stdout_flush=observed,result=result_ref,manifest=manifest,
        output_artifacts_and_claim_including_terminal_bytes=0,
        log_bytes_before_terminal=LOG_BYTES,logs_reserved_bytes=65536,
        completion_requires_final_post_stdout_flush_guard_and_H_durable_exit_zero=True)
    for _ in range(12):
        raw=encode(terminal);size=io.write_bytes+len(raw)
        if terminal['output_artifacts_and_claim_including_terminal_bytes']==size:break
        terminal['output_artifacts_and_claim_including_terminal_bytes']=size
    else:raise ValueError('terminal self-extent fixed point')
    need(len(raw)<=16<<10,'bounded preparation terminal')
    terminal_ref=io.put('TERMINAL_RESOURCE_CHECK.json',raw,terminal=True);io.sync()
    final=io.snapshot();passed=result['passed'] and terminal['resource_pass'] and resource_pass(final,io)
    emit(dict(key=KEY,phase='terminal',passed=passed,resource_pass=resource_pass(final,io),
        result=result_ref,manifest=manifest,terminal=terminal_ref,
        post_all_artifact_fsync=final,stdout_bytes_before_final_line=LOG_BYTES,native_calls=0))
    sys.stdout.flush();sys.stderr.flush()
    passed=passed and resource_pass(io.snapshot(),io)
    signal.setitimer(signal.ITIMER_REAL,0)
    return 0 if passed else 1


if __name__=='__main__':
    try:
        need(len(sys.argv)==2 and re.fullmatch('[0-9a-f]{64}',sys.argv[1]) is not None,
             'one complete explicit protocol SHA')
        raise SystemExit(main(sys.argv[1]))
    except SystemExit:raise
    except BaseException as exc:
        emit(dict(key=KEY,passed=False,error_type=type(exc).__name__,error=str(exc)[:3000],
                  complete_terminal_not_established=True,automatic_retry=False))
        raise SystemExit(1)
