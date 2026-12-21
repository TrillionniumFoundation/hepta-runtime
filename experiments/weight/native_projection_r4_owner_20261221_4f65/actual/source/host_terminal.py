"""Pure terminal admission; malformed or unmatched work is never success."""
import math
from io_support import canonical,need,parse

def verify(raw,p,protocol_sha):
    x=parse(raw);need(type(x) is dict,'terminal object')
    expected={'schema','execution_key','protocol_sha256','passed','status','counts','completed_cases',
              'closure_pins','error','scope','CPU_seconds_worker_increment','wall_seconds_worker','retry_count'}
    need(set(x)==expected,'complete terminal fields')
    need(x['schema']=='hepta.e6-owner.desktop-host-functional-result.v1','terminal schema')
    need(x['execution_key']==p['execution_key'] and x['protocol_sha256']==protocol_sha,'terminal identity')
    need(type(x['passed']) is bool and x['status'] in ['PASS_HOST_QUALIFIED','FAIL_OR_UNKNOWN'],'status types')
    need(type(x['counts']) is dict and set(x['counts'])==set(p['counter_caps']),'complete counters')
    for k,v in x['counts'].items():need(type(v) is int and 0<=v<=p['counter_caps'][k],'bounded integer '+k)
    for a,b in [('elf_load_started','elf_load_returned'),('native_started','native_returned'),
                ('fenv_get_started','fenv_get_returned'),('fenv_set_started','fenv_set_returned')]:
        need(x['counts'][b]<=x['counts'][a],'return without intent')
    need(type(x['completed_cases']) is list and x['completed_cases']==p['case_order'][:len(x['completed_cases'])],'ordered case prefix')
    need(type(x['closure_pins']) is int and 0<=x['closure_pins']<=len(p['files'])+len(p['host_files']),'closure count')
    need(canonical(x['scope'])==canonical(p['scope']),'zero-model scope')
    need(type(x['retry_count']) is int and x['retry_count']==0,'no retry')
    for k in ['CPU_seconds_worker_increment','wall_seconds_worker']:
        need(type(x[k]) in (int,float) and math.isfinite(x[k]) and x[k]>=0,'finite timing')
    if x['passed']:
        need(x['status']=='PASS_HOST_QUALIFIED' and x['error'] is None,'success status')
        need(x['counts']==p['counter_caps'] and x['completed_cases']==p['case_order'],'exact completed budget')
        need(x['closure_pins']==len(p['files'])+len(p['host_files']),'full closure')
    else:need(x['status']=='FAIL_OR_UNKNOWN' and type(x['error']) is dict,'failure retained')
    return x

def admissible(worker,exit_code,reaped,timed_out,group_remaining,parse_error,parent_error):
    return bool(type(worker) is dict and worker.get('passed') is True and type(exit_code) is int and exit_code==0
                and reaped is True and timed_out is False and group_remaining is False
                and parse_error is None and parent_error is None)
