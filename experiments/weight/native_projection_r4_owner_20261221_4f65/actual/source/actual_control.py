"""Frozen-file admission and strict terminal schemas; no native or model work."""
from pathlib import Path
import hashlib,math,os,re,stat
from io_support import canonical,need,parse,pin_read

def checked_stream(pin,executable=False):
    path=Path(pin['path']);need(path.is_absolute() and path.resolve()==path,'canonical closure path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1,'single-link closure')
        need(before.st_size==pin['bytes'],'closure extent')
        if executable:need(before.st_uid==os.geteuid() and before.st_mode&0o022==0,'private immutable-by-driver executable')
        h=hashlib.sha256();size=0
        while True:
            b=os.read(fd,65536)
            if not b:break
            size+=len(b);need(size<=pin['bytes'],'bounded closure');h.update(b)
        after=os.fstat(fd)
        need(all(getattr(before,k)==getattr(after,k) for k in ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink']),'stable closure descriptor')
        need(size==pin['bytes'] and h.hexdigest()==pin['sha256'],'closure identity')
    finally:os.close(fd)

def check_closure(root,p):
    for item in p['files']:pin_read(root,item)
    for item in p['host_files']:checked_stream(item)
    checked_stream(p['runtime_binary'],True)
    for item in p['host_execution_pins']:checked_stream(item)
    need(p['runtime_binary']['source_commit']=='482d393f9ff737e76080cdcb25a6629f0852a3ce','existing build identity')
    need(p['state_dir']==p['execution_root']+'/state','isolated owner state')

def validate_success_result(value,p,psha):
    need(type(value) is dict,'terminal mapping')
    required={'schema','execution_key','protocol_sha256','status','passed','counts','error','MCP_close_error',
        'transaction','CPU_seconds_worker_increment','CPU_seconds_reaped_MCP_children',
        'child_CPU_is_already_in_parent_wait4_scope','wall_seconds_worker','scope','retry_count'}
    need(set(value)==required,'complete terminal fields')
    need(value['schema']=='hepta.e6-owner.actual-functional-result.v1' and value['execution_key']==p['execution_key']
        and value['protocol_sha256']==psha,'terminal subject binding')
    need(value['status']=='PASS_EXISTING_E6_REJECTED_AND_R3_BYTES_RESTORED' and value['passed'] is True
        and value['error'] is None and value['MCP_close_error'] is None,'complete functional result')
    counts=value['counts'];need(type(counts) is dict and set(counts)==set(p['counter_caps']),'all counters present')
    need(all(type(v) is int and v>=0 and v==p['counter_caps'][k] for k,v in counts.items()),'complete paired bounded counts')
    need(canonical(value['scope'])==canonical(p['scope']),'frozen result scope')
    need(type(value['retry_count']) is int and value['retry_count']==0
        and value['child_CPU_is_already_in_parent_wait4_scope'] is True,'cost/retry scope')
    for key in ['CPU_seconds_worker_increment','CPU_seconds_reaped_MCP_children','wall_seconds_worker']:
        v=value[key];need(type(v) in (int,float) and math.isfinite(v) and v>=0,'finite measured cost '+key)
    t=value['transaction'];need(type(t) is dict,'complete transaction object')
    for k in ['candidate_artifact_id','restored_artifact_id']:
        need(type(t.get(k)) is str and re.fullmatch('wg64_[0-9a-f]{64}',t[k]) is not None,'artifact terminal identity')
    need(t['candidate_artifact_id']!=t['restored_artifact_id'],'two retained artifacts')
    expected=dict(p['expected_transaction_scalars'])
    actual={k:v for k,v in t.items() if k not in ['candidate_artifact_id','restored_artifact_id']}
    need(canonical(actual)==canonical(expected),'complete identity/quality/restore/cost scalars')
    return value

def read_worker_terminal(raw,p,psha):
    return validate_success_result(parse(raw),p,psha)

def terminal_admissible(worker,exit_code,reaped,timed,remaining,parse_error,failure):
    return (type(worker) is dict and worker.get('passed') is True and type(exit_code) is int and exit_code==0
        and reaped is True and timed is False and remaining is False and parse_error is None and failure is None)
