#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private post-policy search cursor and canonical JSON budget projection."""
import argparse,hashlib,subprocess,sys
from pathlib import Path
CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
CURSOR=r'''
def cursor(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(w)<2:
        return 4294967293
    mode=byte(w,0)
    present=byte(w,1)
    if mode>1 or present>1 or (mode==0 and length(w)!=2) or (mode==1 and length(w)!=66):
        return 4294967293
    if present==0 and length(s)!=0:
        return 4294967295
    if present==1:
        if length(s)!=64:
            return 4294967295
        i=0
        while i<64:
            if valid_hex(byte(s,i))==0:
                return 4294967295
            i=i+1
    if mode==0:
        return 0
    i=0
    while i<64:
        if valid_hex(byte(w,2+i))==0:
            return 4294967295
        i=i+1
    accepted=1
    if present==1:
        accepted=0
        i=0
        decided=0
        while i<64 and decided==0:
            a=byte(w,2+i)
            b=byte(s,i)
            if a!=b:
                accepted=choose(a>b,1,0)
                decided=1
            i=i+1
    if length(o)<1:
        return 4294967294
    store(o,0,accepted)
    return 1

def valid_hex(x:u64) -> u64:
    return choose((x>=48 and x<=57) or (x>=97 and x<=102),1,0)
'''
# The exact empty CallToolResult::success(ContentBlock::text("")) from the
# original locked rmcp SDK is 79 bytes. Canonical JSON text contains no raw
# ASCII control bytes; the outer JSON string doubles only quotes/backslashes.
BUDGET=r'''
def budget(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(w)!=16 or length(s)<2 or length(s)>1048576:
        return 4294967293
    mode=byte(w,0)
    limit=byte(w,1)
    prior_count=byte(w,2)
    if mode>1 or byte(w,3)!=0 or get32(w,12)!=0:
        return 4294967293
    if limit<1 or limit>32:
        return 4294967295
    if prior_count>=limit:
        return 4294967293
    raw=get32(w,4)
    extra=get32(w,8)
    if raw>1048576 or extra>raw or (prior_count==0 and raw!=0) or (prior_count>0 and raw<2):
        return 4294967293
    if mode==1 and (prior_count!=0 or raw!=0 or extra!=0):
        return 4294967293
    if byte(s,0)!=123 or byte(s,length(s)-1)!=125:
        return 4294967293
    add=escape_count(s)
    if add>length(s):
        return 4294967293
    accept=1
    wire=79+length(s)+add
    count=prior_count
    if mode==0:
        # {"searches":[ + selected canonical rows/comma + ]}.
        comma=choose(prior_count>0,1,0)
        trial_raw=raw+comma+length(s)
        trial_extra=extra+add
        wire=79+15+2+trial_raw+trial_extra
        if prior_count>0 and wire>97280:
            accept=0
        else:
            count=prior_count+1
            raw=trial_raw
            extra=trial_extra
    elif wire>97280 and limit>1:
        accept=0
        limit=limit>>1
    if length(o)<16:
        return 4294967294
    store(o,0,accept)
    store(o,1,limit)
    store(o,2,count)
    store(o,3,0)
    put32(o,4,wire)
    put32(o,8,raw)
    put32(o,12,extra)
    return 16

def get32(w:mutbuf,i:u64) -> u64:
    return byte(w,i)|(byte(w,i+1)<<8)|(byte(w,i+2)<<16)|(byte(w,i+3)<<24)

def put32(o:mutbuf,i:u64,x:u64) -> u64:
    store(o,i,x&255)
    store(o,i+1,(x>>8)&255)
    store(o,i+2,(x>>16)&255)
    store(o,i+3,(x>>24)&255)
    return 0

def escape_count(s:readbuf) -> u64:
    n=0
    i=0
    while i<length(s):
        x=byte(s,i)
        if x<32:
            return 4294967295
        if x==34 or x==92:
            n=n+1
        i=i+1
    return n
'''
PARTS=('{"next_after_id":',',"searches":[','],"session_resume_after_restart":false}')
RENDER=r'''
def render(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    # s is the exact selected canonical row list joined with commas, no [].
    # Its original typed brief serialization and owner policy are mandatory
    # caller dependencies; this renderer does not parse or authorize records.
    if length(w)!=88 or length(s)>1048576:
        return 4294967293
    count=byte(w,0)
    limit=byte(w,1)
    if limit<1 or limit>32:
        return 4294967295
    if count>limit:
        return 4294967293
    i=2
    while i<8:
        if byte(w,i)!=0:
            return 4294967293
        i=i+1
    owned=get64(w,8)
    if owned<count or (count==0 and owned!=0) or get32(w,16)!=length(s):
        return 4294967293
    extra=escape_count(s)
    if extra>length(s) or get32(w,20)!=extra:
        return 4294967293
    if count==0:
        if length(s)!=0:
            return 4294967293
        i=24
        while i<88:
            if byte(w,i)!=0:
                return 4294967293
            i=i+1
    else:
        if length(s)<2 or byte(s,0)!=123 or byte(s,length(s)-1)!=125:
            return 4294967293
        i=24
        while i<88:
            x=byte(w,i)
            if (x<48 or x>57) and (x<97 or x>102):
                return 4294967293
            i=i+1
    next=choose(owned>count,1,0)
    size=FIXED_BYTES+length(s)+choose(next==1,66,4)
    wire=79+size+FIXED_ESCAPES+extra+choose(next==1,2,0)
    if wire>98304:
        return 4294967292
    if length(o)<size:
        return 4294967294
    at=part0(o,0)
    if next==1:
        store(o,at,34)
        i=0
        while i<64:
            store(o,at+1+i,byte(w,24+i))
            i=i+1
        store(o,at+65,34)
        at=at+66
    else:
        at=emit_null(o,at)
    at=part1(o,at)
    i=0
    while i<length(s):
        store(o,at+i,byte(s,i))
        i=i+1
    at=at+length(s)
    at=part2(o,at)
    return at

def get64(w:mutbuf,i:u64) -> u64:
    value=0
    n=0
    while n<8:
        value=value|(byte(w,i+n)<<(n*8))
        n=n+1
    return value
'''

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();root=a.hepta.resolve(strict=True);out=a.output.resolve(strict=True)
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD']).decode().strip()==CORE
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
    assert len('{"searches":['+']}')==15
    sys.path.insert(0,str(root))
    from tools.generate_hia_artifact_publication import document
    from hepta.hia_agent_assembly import render_assembly
    from tools.generate_hia_mcp_reply import literal_writes
    def emitter(name,data):return 'def '+name+'(o:mutbuf,at:u64) -> u64:\n'+literal_writes(data.encode())+'\n    return at+'+str(len(data))+'\n'
    r=RENDER.replace('FIXED_BYTES',str(sum(map(len,PARTS)))).replace('FIXED_ESCAPES',str(sum(x.count('"')+x.count('\\') for x in PARTS)))
    r+='\n'+BUDGET[BUDGET.index('def get32('):BUDGET.index('def put32(')]+BUDGET[BUDGET.index('def escape_count('):]
    r+='\n'+'\n'.join(emitter('part'+str(i),x) for i,x in enumerate(PARTS))+'\n'+emitter('emit_null','null')
    for label,s in (('search_list_cursor',CURSOR),('search_page_budget',BUDGET),('search_list_render',r)):
        raw=render_assembly(document(s,label)).encode();(out/(label+'.hepta')).write_bytes(raw);print(label,len(raw),hashlib.sha256(raw).hexdigest())
if __name__=='__main__':main()
