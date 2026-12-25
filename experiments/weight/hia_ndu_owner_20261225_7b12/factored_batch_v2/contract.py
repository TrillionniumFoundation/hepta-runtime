# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""New complete-bank batch revision; historical v1 remains UNKNOWN.

All external ranges stay <=64 KiB. Host immutable-owner SHA checks are
mandatory; integer HIA checks structure and bindings, not cryptographic SHA.
"""
import hashlib
import json
import struct
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'maxaffine_native_v1'))
from endpoint_codec import encode,decode

Q=1<<48
DIM=33
BATCH=7
MAX_NODES=400
MAX_GROUPS=128
MAX_SCALARS=16384
NODE_BASE=512
GROUP_BASE=NODE_BASE+MAX_NODES*128
PLAN_BYTES=GROUP_BASE+MAX_GROUPS*32
STATE_HEADER=256
FRAME_BYTES=1216
STATE_BYTES=STATE_HEADER+7*FRAME_BYTES
TRACE_HEADER=256
TRACE_BYTES=TRACE_HEADER+BATCH*STATE_BYTES
PARAM_BYTES=MAX_SCALARS*16
OWNED_HEAP_BYTES=PARAM_BYTES+STATE_BYTES+TRACE_BYTES
TARGET='hia_factored33_batch7_v2'
def magic(s):
    assert len(s)==8
    return int.from_bytes(s.encode(),'little')
MAGIC_PLAN=magic('HPTFPLN2')
MAGIC_STATE=magic('HPTFSTA2')
MAGIC_TRACE=magic('HPTFBT02')
PROFILE={'schema':'hepta.factored33.batch.v2','revision':'reconstructed-after-executor-loss',
    'dim':DIM,'scale':Q,'batch':BATCH,'plan_bytes':PLAN_BYTES,'state_bytes':STATE_BYTES,
    'trace_bytes':TRACE_BYTES,'external_buffers':8,'external_buffer_cap':65536,
    'unchanged_vm_step_cap':10000000,'unchanged_vm_heap_cap':16777216,
    'owned_heap_bytes':OWNED_HEAP_BYTES,
    'semantics':'unnormalized_q; terminal_already_includes_current_c; continuation_minus_c_mass',
    'input_parameter_representation':'four_ordered_physical_binary64_Q48_endpoint_chunks',
    'internal_parameter_representation':'decoded_signed_Q48_endpoints',
    'output_commit':'only_after_complete_batch; errors_leave_external_outputs_unchanged',
    'history_authority':'external_immutable_owner_generation_and_full_content_hashes'}
PROFILE_SHA=hashlib.sha256(json.dumps(PROFILE,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def u(b,at):return struct.unpack_from('<Q',b,at)[0]
def i(b,at):return struct.unpack_from('<q',b,at)[0]
def put(b,at,v):struct.pack_into('<Q',b,at,v&((1<<64)-1))
def pair(b,at):return struct.unpack_from('<qq',b,at)
def put_pair(b,at,p):struct.pack_into('<qq',b,at,*p)
def node_at(n):return NODE_BASE+128*n
def group_at(g):return GROUP_BASE+32*g
def frame_at(d):return STATE_HEADER+FRAME_BYTES*d
def enabled(mask,a):return bool(mask&(1<<a))
class Rejected(ValueError):
    def __init__(self,code,message):
        self.code=code
        super().__init__(message)
def require(ok,code,message):
    if not ok:raise Rejected(code,message)

def physical_parameters(q48_body):
    require(type(q48_body) is bytes and len(q48_body)%16==0 and len(q48_body)<=PARAM_BYTES,10,'bounded Q48 pairs')
    from fractions import Fraction
    words=[]
    for v in struct.unpack('<%dq'%(len(q48_body)//8),q48_body):
        w=encode(v)
        require(decode(w)==v,11,'endpoint integer roundtrip')
        require(Fraction(struct.unpack('<d',struct.pack('<Q',w))[0])==Fraction(v,Q),11,'exact physical value')
        words.append(w)
    raw=struct.pack('<%dQ'%len(words),*words)
    return tuple(raw[j*65536:(j+1)*65536] for j in range(4))

def pack_plan(program,physical,identities,generation=1,epoch=1):
    groups,nodes=program['groups'],program['nodes']
    require(type(groups) is list and type(nodes) is list,10,'ordered source arrays')
    out=bytearray(PLAN_BYTES)
    header=[MAGIC_PLAN,2,len(nodes),len(groups),len(b''.join(physical))//16,3,
            *program['transitions'],program['cost'],*program['root_nodes']]
    for j,v in enumerate(header):put(out,8*j,v)
    names=['program','physical_parameters','exact_parameter_stream','scientific_protocol',
           'model','world','source_control','reference','profile','owner','manifest']
    for j,name in enumerate(names):
        raw=bytes.fromhex(PROFILE_SHA if name=='profile' else identities[name])
        require(len(raw)==32 and any(raw),12,'nonzero identity')
        out[128+j*32:160+j*32]=raw
    put(out,480,generation);put(out,488,epoch)
    kinds={'transition':0,'cost':1,'terminal':2,'emission':3}
    for j,g in enumerate(groups):
        for k,v in enumerate([kinds[g['kind']],g['offset'],g['scalars'],0]):put(out,group_at(j)+8*k,v)
    for j,n in enumerate(nodes):
        at=node_at(j);branches=n['branches']
        h=[n['tick'],n['legal_mask'],n['terminal'],*(len(branches.get(str(a),[])) for a in (1,2,3)),0,0]
        for k,v in enumerate(h):put(out,at+8*k,v)
        edges=[e for a in (1,2,3) for e in branches.get(str(a),[])]
        for k,e in enumerate(edges):put(out,at+64+16*k,e['child']);put(out,at+72+16*k,e['emission'])
    validate_plan(bytes(out))
    return bytes(out)

def validate_plan(p):
    require(type(p) is bytes and len(p)==PLAN_BYTES,20,'plan extent')
    require(u(p,0)==MAGIC_PLAN and u(p,8)==2 and u(p,40)==3,21,'plan tag')
    n,g,count=u(p,16),u(p,24),u(p,32)
    require(3<=n<=MAX_NODES and 8<=g<=MAX_GROUPS and 1<=count<=MAX_SCALARS,22,'plan bounds')
    require(p[384:416]==bytes.fromhex(PROFILE_SHA),23,'profile binding')
    require(all(any(p[a:a+32]) for a in range(128,480,32)),23,'identity missing')
    require(0<u(p,480)<1<<63 and 0<u(p,488)<1<<63 and p[496:512]==bytes(16),23,'generation')
    nxt=0
    for j in range(g):
        kind,offset,size,z=struct.unpack_from('<4Q',p,group_at(j))
        require(kind<4 and size==[1089,1,99,33][kind] and offset==nxt and z==0,24,'group ordering/shape')
        nxt+=size
    require(nxt==count and p[group_at(g):]==bytes(PLAN_BYTES-group_at(g)),24,'group coverage')
    used=set()
    def kind(j,k):
        require(j<g and u(p,group_at(j))==k,25,'group kind reference');used.add(j)
    for j in range(6):kind(u(p,48+8*j),0)
    kind(u(p,96),1)
    roots=[u(p,104+8*j) for j in range(3)]
    require(len(set(roots))==3,25,'root uniqueness')
    for j,r in enumerate(roots):require(r<n and u(p,node_at(r))==j,25,'root tick')
    for j in range(n):
        at=node_at(j);tick,mask,term,c1,c2,c3,z1,z2=struct.unpack_from('<8Q',p,at)
        require(tick<=6 and not(z1 or z2),26,'node header')
        require((tick==6 and mask==49) or (tick<6 and mask in (51,55,59)),26,'original action mask')
        kind(term,2);cs=[c1,c2,c3]
        require(sum(cs)<=4 and all((1<=c<=3) if enabled(mask,a) else c==0 for a,c in enumerate(cs,1)),26,'edge counts')
        for e in range(sum(cs)):
            child,emission=struct.unpack_from('<2Q',p,at+64+16*e)
            require(j<child<n and u(p,node_at(child))==tick+1,27,'acyclic tick edge');kind(emission,3)
        require(p[at+64+sum(cs)*16:at+128]==bytes(64-sum(cs)*16),27,'unused edge bytes')
    require(p[node_at(n):GROUP_BASE]==bytes(GROUP_BASE-node_at(n)),27,'unused nodes')
    require(used==set(range(g)),25,'unreferenced parameter group')
    return n,g,count

def validate_bank(p,chunks):
    n,g,count=validate_plan(p)
    require(type(chunks) is tuple and len(chunks)==4,30,'four ordered chunks')
    lengths=[max(0,min(65536,count*16-j*65536)) for j in range(4)]
    require(all(type(b) is bytes and len(b)==e for b,e in zip(chunks,lengths)),30,'chunk completeness')
    raw=b''.join(chunks);dec=bytearray(count*16)
    try:
        for j,w in enumerate(struct.unpack('<%dQ'%(len(raw)//8),raw)):put(dec,8*j,decode(w))
    except ValueError as e:raise Rejected(31,'invalid physical endpoint') from e
    for j in range(g):
        kind,start,size=struct.unpack_from('<3Q',p,group_at(j));low=-24*Q if kind==2 else 0
        for k in range(start,start+size):
            lo,hi=pair(dec,16*k);require(low<=lo<=hi<=Q and hi-lo<=1,32,'primitive bounds')
        if kind==0:
            for row in range(33):
                ps=[pair(dec,(start+row*33+k)*16) for k in range(33)]
                require(sum(x[0] for x in ps)<=Q<=sum(x[1] for x in ps),33,'transition normalization')
    for node in range(n):
        at=node_at(node);edge=0
        for a in (1,2,3):
            cnt=u(p,at+16+8*a)
            if cnt:
                offsets=[u(p,group_at(u(p,at+72+16*(edge+k)))+8) for k in range(cnt)]
                for h in range(33):
                    ps=[pair(dec,(o+h)*16) for o in offsets]
                    require(sum(x[0] for x in ps)<=Q<=sum(x[1] for x in ps),34,'branch normalization')
            edge+=cnt
    return bytes(dec)

def initial(p,case,root,belief):
    validate_plan(p)
    require(0<=case<12 and 0<=root<3 and len(belief)==33,40,'input selection')
    node=u(p,104+8*root);out=bytearray(STATE_BYTES)
    h=[MAGIC_STATE,2,1,0,case,0,0,root,node,u(p,node_at(node)),255,0,0,0,0,0]
    for j,x in enumerate(h):put(out,8*j,x)
    for dst,src in ((128,128),(160,160),(192,416),(224,448)):out[dst:dst+32]=p[src:src+32]
    put(out,frame_at(0)+8,node)
    for j,x in enumerate(belief):put_pair(out,frame_at(0)+64+16*j,x)
    validate_state(p,bytes(out))
    return bytes(out)

def validate_state(p,s,allow_done=False):
    require(type(s) is bytes and len(s)==STATE_BYTES,40,'state extent')
    h=[u(s,8*j) for j in range(16)]
    require(h[0]==MAGIC_STATE and h[1]==2 and h[4]<12 and h[7]<3 and h[6]<8192,41,'state header')
    require(h[8]==u(p,104+8*h[7]) and h[9]==u(p,node_at(h[8])) and h[14]==h[15]==0,41,'root binding')
    require(all(s[d:d+32]==p[a:a+32] for d,a in ((128,128),(160,160),(192,416),(224,448))),42,'state identity')
    done=h[3]==2
    if done:
        require(allow_done and h[2]==2 and h[5]==1 and h[11] in (0,1) and ((h[11]==0 and h[10]==255) or (h[11]==1 and h[10]<6)),43,'done state')
    else:require(h[10]==255 and h[11]==h[12]==h[13]==0,43,'pending selection')
    init=h[2]==1
    require((init and h[3]==0 and h[5]==h[6]==0) or (h[2]==2 and h[3] in ((1,2) if allow_done else (1,)) and 1<=h[5]<=7),43,'state phase')
    frames=1 if init else h[5]
    require(init or h[6]>0,43,'noninitial step count')
    require(frames+h[9]<=7,44,'stack depth')
    for d in range(frames):
        at=frame_at(d);phase,node,action,edge,z1,z2=struct.unpack_from('<6Q',s,at)
        require(node<u(p,16) and u(p,node_at(node))==h[9]+d and not(z1 or z2),44,'frame node')
        require(d!=0 or node==h[8],44,'root frame')
        require(phase in (0,1,2) and (phase!=2 or (done and d==0)),44,'frame phase')
        require(not init or phase==0,44,'initial frame must be new')
        require(phase!=1 or u(p,node_at(node))<6,44,'terminal frame cannot resume')
        if d<frames-1:
            require(phase==1 and action in (1,2,3),44,'parent frame phase')
            base=sum(u(p,node_at(node)+16+8*a) for a in range(1,action))
            require(edge<u(p,node_at(node)+16+8*action),44,'parent edge')
            require(u(s,frame_at(d+1)+8)==u(p,node_at(node)+64+16*(base+edge)),44,'child link')
        qs=[pair(s,at+64+16*j) for j in range(33)];width=33+2280*d
        require(all(0<=lo<=hi<=Q+width for lo,hi in qs) and sum(lo for lo,hi in qs)<=Q and sum(hi-lo for lo,hi in qs)<=width,45,'wide q interval')
        if d==0:require(sum(hi for lo,hi in qs)>=Q and all(hi-lo<=1 for lo,hi in qs),45,'root mass')
        pred=[pair(s,at+592+16*j) for j in range(33)]
        if phase==0:
            require(action==edge==0 and s[at+48:at+64]==bytes(16) and s[at+592:at+1216]==bytes(624),46,'new frame scratch')
        else:
            require(all(-32*Q<=lo<=hi<=2*Q for lo,hi in [pair(s,at+48),*(pair(s,at+1120+16*a) for a in range(6))]),46,'value domain')
            if u(p,node_at(node))<6:
                require(action in (1,2,3) and 0<u(p,node_at(node)+16+8*action) and edge<=u(p,node_at(node)+16+8*action),46,'continuation cursor')
                require(all(0<=lo<=hi<=Q+width+2212 for lo,hi in pred) and sum(lo for lo,hi in pred)<=Q and sum(hi-lo for lo,hi in pred)<=width+2212,46,'predicted mass')
            else:require(pred==[(0,0)]*33 and action==edge==0,46,'terminal scratch')
            mask=u(p,node_at(node)+8)
            require(all(enabled(mask,a) or pair(s,at+1120+16*a)==(0,0) for a in range(6)),46,'disabled scores')
    require(s[frame_at(frames):]==bytes(STATE_BYTES-frame_at(frames)),47,'unused frames')
    return frames

def directed_product(a,b,upper):
    from fractions import Fraction
    f=Fraction(a*b,Q)
    return -((-f.numerator)//f.denominator) if upper else f.numerator//f.denominator

def interval_product(a,b):
    require(0<=b[0]<=b[1],50,'nonnegative mass')
    return (directed_product(a[0],b[1] if a[0]<0 else b[0],False),
            directed_product(a[1],b[0] if a[1]<0 else b[1],True))

def dot(a,q):
    ps=[interval_product(x,y) for x,y in zip(a,q)]
    return tuple(sum(x[k] for x in ps) for k in (0,1))

def step(p,params,raw):
    """Exact-Fraction interval oracle, never a production native fallback."""
    validate_state(p,raw);s=bytearray(raw)
    def group(j):
        at=group_at(j);o,n=u(p,at+8),u(p,at+16)
        return [pair(params,16*(o+k)) for k in range(n)]
    if u(s,16)==1:
        put(s,16,2);put(s,24,1);put(s,40,1);put(s,48,1)
        validate_state(p,bytes(s));return bytes(s)
    d=u(s,40)-1;at=frame_at(d);node=u(s,at+8);na=node_at(node);tick=u(p,na);mask=u(p,na+8)
    q=[pair(s,at+64+16*j) for j in range(33)];cost=group(u(p,96))[0]
    def begin_action(a):
        put(s,at+16,a);put(s,at+24,0)
        put_pair(s,at+48,dot([(-cost[1],-cost[0])]*33,q))
    def push():
        a,e=u(s,at+16),u(s,at+24)
        base=sum(u(p,na+16+8*j) for j in range(1,a));ea=na+64+16*(base+e)
        child,emission=u(p,ea),group(u(p,ea+8));ca=frame_at(d+1);put(s,ca+8,child)
        for j in range(33):put_pair(s,ca+64+16*j,interval_product(emission[j],pair(s,at+592+16*j)))
        put(s,40,d+2)
    def finish():
        scores={a:pair(s,at+1120+16*a) for a in range(6) if enabled(mask,a)}
        value=tuple(max(v[k] for v in scores.values()) for k in (0,1))
        if d:
            pa=frame_at(d-1);old=pair(s,pa+48);put_pair(s,pa+48,tuple(old[k]+value[k] for k in (0,1)))
            put(s,pa+24,u(s,pa+24)+1);s[at:at+FRAME_BYTES]=bytes(FRAME_BYTES);put(s,40,d)
        else:
            winner=max(scores,key=lambda a:(scores[a][0],-a))
            cert=all(scores[winner][0]>v[1] if a<winner else scores[winner][0]>=v[1] for a,v in scores.items() if a!=winner)
            put(s,at,2);put(s,24,2);put(s,80,winner if cert else 255);put(s,88,int(cert));put_pair(s,96,value)
    if u(s,at)==0:
        term=group(u(p,na+16))
        for k,a in enumerate((0,4,5)):put_pair(s,at+1120+16*a,dot(term[k*33:(k+1)*33],q))
        if tick==6:finish()
        else:
            tr=group(u(p,48+8*tick))
            for j in range(33):put_pair(s,at+592+16*j,dot([tr[k*33+j] for k in range(33)],q))
            put(s,at,1);begin_action(1);push()
    else:
        a,e=u(s,at+16),u(s,at+24)
        if e<u(p,na+16+8*a):push()
        else:
            put_pair(s,at+1120+16*a,pair(s,at+48))
            after=[j for j in range(a+1,4) if enabled(mask,j)]
            if after:begin_action(after[0]);push()
            else:finish()
    put(s,48,u(s,48)+1);validate_state(p,bytes(s),allow_done=True)
    return bytes(s)

def batch_reference(p,chunks,s):
    params=validate_bank(p,chunks);validate_state(p,s);trace=[]
    for _ in range(BATCH):
        s=step(p,params,s);trace.append(s)
        if u(s,24)==2:break
    return s,trace
