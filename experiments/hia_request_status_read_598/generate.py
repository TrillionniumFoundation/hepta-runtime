#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private request_status JSON projection from original verified typed facts."""
import argparse,sys,subprocess,hashlib
from pathlib import Path
CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
DISPATCH=('accepted','unknown','completed','failed')
ASYNC=('unknown','queued','running','settling','completed','failed','cancelled_before_dispatch','cancelled_future')
RESULT=('not_retained_legacy_or_unavailable','not_retained_policy','unknown','stored','overflow','not_retained_dto','not_completed')
# Split overlapping fixed text into exact reusable emitters. No output bytes
# or old schema semantics change; the historical compiler's token limit stays.
AUTO='"automatic_retry":false,'
DISP='"dispatch_state":"'
EARLY='","early_return_async_start_supported":'
META=',"metadata_lookup_does_not_prove_delivery_or_business_success":true'
REQ=',"request_id":"'
ASYNC_START=['{"async_state":"','@async','","audit_metadata_available":','@audit',',',AUTO,'"cancellation_does_not_prove_remote_effect_stopped":true,',DISP]
ASYNC_MIDDLE=[',"execution_resume_after_restart":false']
ASYNC_END=[META,',"owned_future_active":','@active',',"remote_termination_confirmed":false',REQ,'@id']
END=['","result_bytes":','@payload',',"result_state":"','@result','","retained_tools":["host_list","host_health","effective_config"],"tool_name":"','@tool','"}']
TEMPLATES={
 'normal':['{',AUTO,DISP,'@dispatch',EARLY,'false',',"elapsed_ms":','@elapsed',META,REQ,'@id']+END,
 'async_normal':ASYNC_START+['@dispatch',EARLY,'true',',"elapsed_ms":','@elapsed']+ASYNC_MIDDLE+ASYNC_END+END,
 'fallback':ASYNC_START+['@dispatch',EARLY,'true']+ASYNC_MIDDLE+[',"inner_receipt_available":false']+ASYNC_END+['","result_state":"unavailable"}'],
}
MAIN=r'''
def status(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(w)!=0 or length(s)<96 or length(s)>160:
        return 4294967293
    if valid_header(s)==0 or valid_id(s)==0:
        return 4294967295
    if byte(s,0)==1:
        if valid_fallback(s)==0:
            return 4294967295
        return render_fallback(s,o,async_state(s),byte(s,4),future_active(s),1,0,0,0,0,0)
    if valid_normal(s)==0:
        return 4294967295
    if byte(s,1)==1:
        return render_async_normal(s,o,async_state(s),byte(s,4),future_active(s),byte(s,6),byte(s,8),get64(s,16),result_state(s),get64(s,24),length(s)-96)
    return render_normal(s,o,0,0,0,byte(s,6),byte(s,8),get64(s,16),result_state(s),get64(s,24),length(s)-96)

def valid_header(s:readbuf) -> u64:
    if byte(s,0)>1 or byte(s,1)>1 or byte(s,2)>3 or byte(s,3)>5 or byte(s,4)>1 or byte(s,5)>1 or byte(s,6)>3 or byte(s,7)>5 or byte(s,8)>1:
        return 0
    i=9
    while i<16:
        if byte(s,i)!=0:
            return 0
        i=i+1
    if byte(s,8)==0 and get64(s,16)!=0:
        return 0
    if byte(s,7)!=2 and get64(s,24)!=0:
        return 0
    if get64(s,24)>65536:
        return 0
    if byte(s,1)==0 and (byte(s,2)!=0 or byte(s,3)!=0 or byte(s,4)!=0 or byte(s,5)!=0):
        return 0
    return 1

def valid_id(s:readbuf) -> u64:
    i=32
    while i<96:
        x=byte(s,i)
        if (x<48 or x>57) and (x<97 or x>102):
            return 0
        i=i+1
    return 1

def valid_fallback(s:readbuf) -> u64:
    # These facts are supplied only by the original double audit check.
    if byte(s,1)!=1 or byte(s,4)!=0 or byte(s,5)!=1 or byte(s,6)!=1 or byte(s,7)!=0 or byte(s,8)!=0 or length(s)!=96:
        return 0
    return 1

def valid_normal(s:readbuf) -> u64:
    if byte(s,5)!=0 or length(s)==96:
        return 0
    i=96
    while i<length(s):
        x=byte(s,i)
        if (x<97 or x>122) and x!=95:
            return 0
        i=i+1
    if byte(s,7)!=0 and tool_eligible(s,length(s)-96)==0:
        return 0
    return 1

def async_state(s:readbuf) -> u64:
    if byte(s,2)!=0:
        return byte(s,2)
    if byte(s,3)>=2:
        return byte(s,3)+2
    return 0

def future_active(s:readbuf) -> u64:
    return choose(byte(s,2)!=0,1,0)

def result_state(s:readbuf) -> u64:
    if byte(s,7)==0:
        return 1-tool_eligible(s,length(s)-96)
    return byte(s,7)+1

def get64(s:readbuf,at:u64) -> u64:
    value=0
    i=0
    while i<8:
        value=value|(byte(s,at+i)<<(i*8))
        i=i+1
    return value

def div10(x:u64) -> u64:
    # Exact unsigned Euclidean long division; no wide multiply or overflow.
    q=0
    r=0
    i=64
    while i>0:
        i=i-1
        r=(r<<1)|((x>>i)&1)
        if r>=10:
            r=r-10
            q=q|(1<<i)
    return q

def digits(x:u64) -> u64:
    count=1
    while x>=10:
        x=div10(x)
        count=count+1
    return count

def emit_number(o:mutbuf,at:u64,x:u64) -> u64:
    n=digits(x)
    i=n
    while i>0:
        i=i-1
        q=div10(x)
        store(o,at+i,x-q*10+48)
        x=q
    return at+n

def length_nullable(present:u64,v:u64) -> u64:
    if present==0:
        return 4
    return digits(v)

def emit_nullable(o:mutbuf,at:u64,present:u64,v:u64) -> u64:
    if present==0:
        return emit_null(o,at)
    return emit_number(o,at,v)

def copy_span(s:readbuf,o:mutbuf,at:u64,start:u64,n:u64) -> u64:
    i=0
    while i<n:
        store(o,at+i,byte(s,start+i))
        i=i+1
    return at+n
'''

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();root=a.hepta.resolve(strict=True)
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD']).decode().strip()==CORE
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
    sys.path.insert(0,str(root))
    from tools.generate_hia_artifact_publication import document
    from hepta.hia_agent_assembly import render_assembly
    from tools.generate_hia_mcp_reply import literal_writes
    def emitter(name,data):return 'def '+name+'(o:mutbuf,at:u64) -> u64:\n'+literal_writes(data.encode())+'\n    return at+'+str(len(data))+'\n'
    def variants(name,values):
        s='def emit_'+name+'(o:mutbuf,at:u64,code:u64) -> u64:\n';t='def length_'+name+'(code:u64) -> u64:\n'
        for i,v in enumerate(values[:-1]):
            s+=f'    if code=={i}:\n'+literal_writes(v.encode(),indent='        ')+'\n        return at+'+str(len(v))+'\n'
            t+=f'    if code=={i}:\n        return {len(v)}\n'
        v=values[-1];s+=literal_writes(v.encode())+'\n    return at+'+str(len(v))+'\n';t+='    return '+str(len(v))+'\n'
        return s+'\n'+t
    eligible='def tool_eligible(s:readbuf,n:u64) -> u64:\n'
    for name in ('host_list','host_health','effective_config'):
        eligible+=f'    if n=={len(name)}:\n        if '+' and '.join(f'byte(s,{96+i})=={ord(c)}' for i,c in enumerate(name))+':\n            return 1\n'
    eligible+='    return 0\n'
    dynamic={
      '@async':('length_async(st)','emit_async(o,at,st)'), '@audit':('length_bool(audit)','emit_bool(o,at,audit)'),
      '@dispatch':('length_dispatch(dispatch)','emit_dispatch(o,at,dispatch)'), '@elapsed':('length_nullable(ep,elapsed)','emit_nullable(o,at,ep,elapsed)'),
      '@active':('length_bool(active)','emit_bool(o,at,active)'), '@id':('64','copy_span(s,o,at,32,64)'),
      '@payload':('length_nullable(choose(rs==3,1,0),payload)','emit_nullable(o,at,choose(rs==3,1,0),payload)'),
      '@result':('length_result(rs)','emit_result(o,at,rs)'), '@tool':('tl','copy_span(s,o,at,96,tl)'),
    }
    literals={}; bodies=[]
    for name,tokens in TEMPLATES.items():
        static=sum(len(x) for x in tokens if not x.startswith('@'))
        fn=f'def render_{name}(s:readbuf,o:mutbuf,st:u64,audit:u64,active:u64,dispatch:u64,ep:u64,elapsed:u64,rs:u64,payload:u64,tl:u64) -> u32:\n'
        fn+='    size='+str(static)+'+'+'+'.join(dynamic[x][0] for x in tokens if x.startswith('@'))+'\n    if length(o)<size:\n        return 4294967294\n    at=0\n'
        for x in tokens:
            if x.startswith('@'): call=dynamic[x][1]
            else: label=literals.setdefault(x,'part'+str(len(literals)));call=label+'(o,at)'
            fn+='    at='+call+'\n'
        bodies.append(fn+'    return at\n')
    program=MAIN+'\n'+eligible+'\n'+variants('dispatch',DISPATCH)+'\n'+variants('async',ASYNC)+'\n'+variants('result',RESULT)+'\n'+variants('bool',('false','true'))+'\n'+emitter('emit_null','null')+'\n'+'\n'.join(emitter(label,x) for x,label in literals.items())+'\n'+'\n'.join(bodies)
    raw=render_assembly(document(program,'request_status_read_projection')).encode();a.output.write_bytes(raw);print(len(raw),hashlib.sha256(raw).hexdigest())
if __name__=='__main__':main()
