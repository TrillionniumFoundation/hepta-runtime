"""Bounded original history/archive pure JSON rendering after verified selected rows."""
from pathlib import Path
from hashlib import sha256
import sys
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D.parent/'hia-train3-1410-review'))
from tools.generate_hia_artifact_publication import document
from hepta.hia_agent_assembly import render_assembly
from tools.generate_hia_mcp_reply import literal_writes
archive_pre=b'{"archive_retention":"no_automatic_metadata_eviction","automatic_operation_retry":false,"contains_parameters_or_output":false,"coverage":"metadata_retained_at_archive_introduction_and_subsequent_admitted_requests","history_is_live":true,"next_after_id":'
history_pre=b'{"automatic_operation_retry":false,"cross_session_resume":false,"history_is_live":true,"next_after_id":'
post_next=b',"requests":['
archive_post=b'],"total":'
history_post=b'],"retention":{"global":512,"per_session":128},"session_scope":"native_mcp_session_only","status_semantics":"native_request_dispatch_observation_not_side_effect_delivery_or_business_success"}'
row_parts=(b'{"accepted_unix_ms":',b',"elapsed_ms":',b',"request_id":"',b'","state":"',b'","tool_name":"',b'"}')
STATES=('unknown','accepted','completed','failed')
def emit(name,data):
 return 'def '+name+'(o:mutbuf, at:u64) -> u64:\n'+literal_writes(data)+'\n    return at+'+str(len(data))+'\n'
def variants(name,values):
 s='def emit_'+name+'(o:mutbuf,at:u64,code:u64) -> u64:\n'
 for i,v in enumerate(values[:-1]):
  s+=f'    if code == {i}:\n'+literal_writes(v.encode(),indent='        ')+'\n        return at+'+str(len(v))+'\n'
 s+=literal_writes(values[-1].encode())+'\n    return at+'+str(len(values[-1]))+'\n'
 n='def length_'+name+'(code:u64) -> u64:\n'
 for i,v in enumerate(values[:-1]):n+=f'    if code == {i}:\n        return {len(v)}\n'
 return s+'\n'+n+f'    return {len(values[-1])}\n'
def source():
 fixed=sum(map(len,row_parts))+64
 p=f'''
def history(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s) < 11 or length(s)>4971:
        return 4294967293
    mode=byte(s,0)
    n=byte(s,1)
    more=byte(s,2)
    if mode>1 or n>32 or more>1 or length(s)!=11+n*155:
        return 4294967293
    if mode==0 and get64(s,3)!=0:
        return 4294967293
    if more==1 and n==0:
        return 4294967293
    size=rows_extent(s,n)
    if size>=4294967291:
        return size
    extent=size+fixed_extent(s,mode,more)
    if length(o)<extent:
        return 4294967294
    at=emit_prefix(s,o,mode,more,n)
    at=emit_rows(s,o,at,n)
    at=emit_suffix(s,o,at,mode)
    return at

def rows_extent(s:readbuf,n:u64) -> u64:
    i=0
    size=0
    while i<n:
        p=11+i*155
        k=byte(s,p+64)
        state=byte(s,p+129)
        flag=byte(s,p+146)
        if k<1 or k>64 or state>3 or flag>1:
            return 4294967293
        j=0
        while j<64:
            x=byte(s,p+j)
            if (x<48 or x>57) and (x<97 or x>102):
                return 4294967293
            y=byte(s,p+65+j)
            if j<k:
                if (y<97 or y>122) and y!=95:
                    return 4294967293
            else:
                if y!=0:
                    return 4294967293
            j=j+1
        if flag==0 and get64(s,p+147)!=0:
            return 4294967293
        if get64(s,p+138)!=0:
            return 4294967291
        size=size+{fixed}+k+length_state(state)+digits(get64(s,p+130))+optional_digits(flag,get64(s,p+147))
        if i>0:
            size=size+1
        i=i+1
    return size

def fixed_extent(s:readbuf,mode:u64,more:u64) -> u64:
    size={len(history_pre)+len(post_next)+len(history_post)}
    if mode==1:
        size={len(archive_pre)+len(post_next)+len(archive_post)+1}+digits(get64(s,3))
    if more==1:
        return size+66
    return size+4

def emit_prefix(s:readbuf,o:mutbuf,mode:u64,more:u64,n:u64) -> u64:
    at=0
    if mode==0:
        at=history_pre(o,0)
    else:
        at=archive_pre(o,0)
    if more==1:
        p=11+(n-1)*155
        store(o,at,34)
        j=0
        while j<64:
            store(o,at+1+j,byte(s,p+j))
            j=j+1
        store(o,at+65,34)
        at=at+66
    else:
        at=emit_null(o,at)
    return post_next(o,at)

def emit_rows(s:readbuf,o:mutbuf,at:u64,n:u64) -> u64:
    i=0
    while i<n:
        p=11+i*155
        if i>0:
            store(o,at,44)
            at=at+1
        at=emit_row(s,o,at,p)
        i=i+1
    return at

def emit_row(s:readbuf,o:mutbuf,at:u64,p:u64) -> u64:
    at=row0(o,at)
    at=emit_number(o,at,get64(s,p+130))
    at=row1(o,at)
    at=emit_optional(o,at,byte(s,p+146),get64(s,p+147))
    at=row2(o,at)
    j=0
    while j<64:
        store(o,at+j,byte(s,p+j))
        j=j+1
    at=at+64
    at=row3(o,at)
    at=emit_state(o,at,byte(s,p+129))
    at=row4(o,at)
    k=byte(s,p+64)
    j=0
    while j<k:
        store(o,at+j,byte(s,p+65+j))
        j=j+1
    at=at+k
    return row5(o,at)

def emit_suffix(s:readbuf,o:mutbuf,at:u64,mode:u64) -> u64:
    if mode==0:
        return history_post(o,at)
    at=archive_post(o,at)
    at=emit_number(o,at,get64(s,3))
    store(o,at,125)
    return at+1

def get64(s:readbuf,p:u64) -> u64:
    v=0
    i=0
    while i<8:
        v=v|(byte(s,p+i)<<(i*8))
        i=i+1
    return v

def div10(x:u64) -> u64:
    q = (x>>1)+(x>>2)
    q = q+(q>>4)
    q = q+(q>>8)
    q = q+(q>>16)
    q = q+(q>>32)
    q = q>>3
    r = x-q*10
    if r >= 10:
        return q+1
    return q

def digits(x:u64) -> u64:
    count=1
    while x>=10:
        x=div10(x)
        count=count+1
    return count

def optional_digits(flag:u64,x:u64) -> u64:
    if flag==0:
        return 4
    return digits(x)

def emit_number(o:mutbuf,at:u64,x:u64) -> u64:
    count=digits(x)
    i=count
    while i>0:
        i=i-1
        q=div10(x)
        store(o,at+i,x-q*10+48)
        x=q
    return at+count

def emit_optional(o:mutbuf,at:u64,flag:u64,x:u64) -> u64:
    if flag==0:
        return emit_null(o,at)
    return emit_number(o,at,x)
'''
 return p+'\n'+variants('state',STATES)+'\n'.join(emit(k,v) for k,v in [('archive_pre',archive_pre),('history_pre',history_pre),('post_next',post_next),('archive_post',archive_post),('history_post',history_post),('emit_null',b'null')]+[(f'row{i}',v) for i,v in enumerate(row_parts)])
if __name__=='__main__':
 raw=render_assembly(document(source(),'history_archive_projection')).encode()
 (D/'history_projection.hepta').write_bytes(raw);print(len(raw),sha256(raw).hexdigest())
