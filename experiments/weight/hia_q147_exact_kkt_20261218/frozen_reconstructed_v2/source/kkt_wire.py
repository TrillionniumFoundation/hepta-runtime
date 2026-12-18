"""Lossless archive-to-ABI representation only; no actual KKT decision here."""
from fractions import Fraction as F
from io import BytesIO
import ast,gzip,hashlib,json,math,struct,zipfile
from kkt_layout import *
from io_support import parse

ACTIVE = [966,1732,1909,2658]
NPY_SCHEMA = {
 'hidden49':('<f8',(1387,49),8),'BP4_q':('<f8',(1387,6),8),
 'masks':('|b1',(1387,6),1),'desired_actions':('|u1',(1387,),1),
 'global_ids':('<i8',(1387,),8),'world_indices':('<i4',(1387,),4),
 'local_states':('<i4',(1387,),4),'comparison_rows':('<i4',(3423,5),4),
 'reference_head':('<f8',(4,49),8),'target_position':('<i8',(),8)}
EVIDENCE_NAMES = {
 'CANDIDATE_FROZEN.safetensors','COMPILED_INNER.json.gz','EXACT_SOLUTION.private.json',
 'ORIGINAL_KKT_RESULT.json','PROTECTED_INPUTS.private.npz'}

def need(value,label):
    if not value:raise ValueError(label)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def exact_record(record):
    need(type(record) is dict and set(record)=={'exact','value'},'exact record schema')
    exact=record['exact']
    need(type(exact) is list and len(exact)==2 and all(type(x) is str for x in exact),'hex fraction')
    n,d=(int(x,16) for x in exact);need(d>0,'positive denominator')
    return F(n,d)

def signed(value):
    need(type(value) is int and abs(value)<1<<INPUT_BITS,'signed input range')
    return abs(value).to_bytes(MAG_BYTES,'little')+struct.pack('<Q',int(value<0))

def scaled(value,D):
    value=F(value);need(D%value.denominator==0,'exact common denominator')
    return signed(value.numerator*(D//value.denominator))

def word32_exact(value):
    original=value;value=F(value)
    floating=original if type(original) is float else float(value)
    need(math.isfinite(floating) and abs(value)<=1,'F32 unit scope')
    raw=struct.pack('<f',floating)
    need(F(struct.unpack('<f',raw)[0])==value,'exact F32 input value')
    return struct.unpack('<I',raw)[0]

def header(mode,n,start):
    return struct.pack('<16Q',MAGIC,1,mode,n,TOTAL_CONSTRAINTS,start,DIM,FEATURES,
        ACTIVE_COUNT,SIGNED_BYTES,INPUT_BITS,WORKSPACE_BYTES,TOTAL_FIXED,H_SCALE,0,0)

def common(D,q,base_words,candidate,lower_words,upper_words,lambdas,active):
    need(type(D) is int and 0<D<1<<INPUT_BITS and D%(1<<150)==0,'positive midpoint-grid denominator')
    need(len(q)==DIM and len(lambdas)==ACTIVE_COUNT,'fixed witness dimensions')
    need(len(active)==ACTIVE_COUNT and active==sorted(set(active)) and 0<=active[0]<=active[-1]<TOTAL_CONSTRAINTS,'active index order')
    arrays=[base_words,candidate,lower_words,upper_words]
    need(all(len(x)==DIM for x in arrays),'F32 array dimensions')
    need(all(type(word) is int and 0<=word<=0xffffffff and word&0x7fffffff<=0x3f800000
             for array in arrays for word in array),'finite unit F32 words')
    raw=signed(D)+b''.join(scaled(x,D) for x in q)
    raw+=b''.join(struct.pack('<147Q',*array) for array in arrays)
    raw+=b''.join(scaled(x,D) for x in lambdas)+struct.pack('<4Q',*active)
    need(len(raw)==COMMON_BYTES-HEADER_BYTES,'common prefix length')
    return raw

def row_bytes(gid,mask,w,u,hidden_raw,rhs,D):
    need(len(hidden_raw)==FEATURES*8,'raw H49 bytes')
    raw=struct.pack('<4Q',gid,mask,w,u)+hidden_raw+scaled(rhs,D)
    need(len(raw)==ROW_BYTES,'row length');return raw

def npy_payload(raw,descr,shape,itemsize):
    need(raw[:8]==b'\x93NUMPY\x01\x00' and len(raw)>=10,'NPY v1 only')
    n=struct.unpack_from('<H',raw,8)[0]
    need(n<=4096 and 10+n<=len(raw),'bounded NPY header')
    header_text=raw[10:10+n].decode('latin1')
    need(header_text.endswith('\n'),'NPY header newline')
    meta=ast.literal_eval(header_text)
    need(type(meta) is dict and set(meta)=={'descr','fortran_order','shape'} and
         meta['descr']==descr and meta['fortran_order'] is False and meta['shape']==shape,'NPY exact schema')
    count=math.prod(shape);payload=raw[10+n:]
    need(len(payload)==count*itemsize,'NPY complete C layout')
    return payload

def arrays_from_npz(raw):
    need(len(raw)<=1<<20,'bounded compressed NPZ')
    with zipfile.ZipFile(BytesIO(raw)) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        need(len(infos)==len(NPY_SCHEMA)==10 and set(names)=={k+'.npy' for k in NPY_SCHEMA},'unique exact NPZ members')
        need(all(i.file_size<=1<<20 and i.compress_size<=1<<20 for i in infos) and
             sum(i.file_size for i in infos)<=2<<20,'bounded NPZ payloads')
        result={name:npy_payload(z.read(name+'.npy'),*spec) for name,spec in NPY_SCHEMA.items()}
    return result

def candidate_words(raw):
    need(len(raw)==17592,'original complete checkpoint size')
    n=struct.unpack_from('<Q',raw)[0]
    need(n==288,'exact safetensors header length')
    header=parse(raw[8:8+n])
    expected={
     'network.w1':{'dtype':'F32','shape':[48,85],'data_offsets':[0,16320]},
     'network.b1':{'dtype':'F32','shape':[48],'data_offsets':[16320,16512]},
     'network.w2':{'dtype':'F32','shape':[4,48],'data_offsets':[16512,17280]},
     'network.b2':{'dtype':'F32','shape':[4],'data_offsets':[17280,17296]}}
    need(header==expected and 8+n+17296==len(raw),'exact original four tensor descriptors')
    base=8+n;result=[]
    for action in range(3):
        result.extend(struct.unpack_from('<48I',raw,base+16512+action*48*4))
        result.append(struct.unpack_from('<I',raw,base+17280+action*4)[0])
    need(len(result)==147,'candidate Q147 word order')
    return result

def bounded_gzip(raw):
    with gzip.GzipFile(fileobj=BytesIO(raw)) as f:
        out=f.read((16<<20)+1)
        need(len(out)<=16<<20 and f.read(1)==b'','bounded complete compiled JSON')
        return out

def encode_archived(blobs):
    """Only serialization, schema, literal provenance and metadata identity checks."""
    need(set(blobs)==EVIDENCE_NAMES,'five original evidence blobs')
    compiled=parse(bounded_gzip(blobs['COMPILED_INNER.json.gz']))
    proof=parse(blobs['EXACT_SOLUTION.private.json'])
    original=parse(blobs['ORIGINAL_KKT_RESULT.json'])
    arrays=arrays_from_npz(blobs['PROTECTED_INPUTS.private.npz'])
    need(compiled['closure_arrays_sha256']==sha(blobs['PROTECTED_INPUTS.private.npz']),'original closure array identity')
    need(compiled['protected_states']==1387 and compiled['variables']==DIM,'original domain dimensions')
    need(proof['active_rows']==ACTIVE and len(proof['Q147'])==DIM and len(proof['lambda'])==ACTIVE_COUNT and len(proof['rhs'])==ACTIVE_COUNT,'original selected witness dimensions')
    need(proof['provenance']=='new rational reconstruction; original F64 endpoint unchanged','original provenance literal')
    need(original['protocol_sha256']=='879b4098b0e5b450b972b666229d68cedec983a94a67449f3abde4129de8cf71','original exact construction protocol')
    need(original['original_direct_planning_gate'] is False and original['original_gate_modified'] is False,'historical gate remains false')
    need(original['reconstructed_full_safetensors_sha256']==sha(blobs['CANDIDATE_FROZEN.safetensors']),'original candidate receipt identity')
    q=[exact_record(x) for x in proof['Q147']]
    lambdas=[exact_record(x) for x in proof['lambda']]
    rhs=[exact_record(x) for x in compiled['delta_rhs']]
    lower=[F(x) for x in compiled['inward_F32_lower']]
    upper=[F(x) for x in compiled['inward_F32_upper']]
    need(len(rhs)==TOTAL_CONSTRAINTS and len(compiled['reserves'])==TOTAL_CONSTRAINTS and
         len(lower)==len(upper)==DIM and len(compiled['fixed_comparisons'])==TOTAL_FIXED,'original complete row counts')
    need([exact_record(x) for x in proof['rhs']]==[rhs[i] for i in ACTIVE],'active RHS representation identity')
    reference=struct.unpack('<196d',arrays['reference_head'])
    base=[F(x) for x in reference[:DIM]]
    base_words=[word32_exact(x) for x in reference[:DIM]]
    lower_words=[word32_exact(x) for x in compiled['inward_F32_lower']]
    upper_words=[word32_exact(x) for x in compiled['inward_F32_upper']]
    words=candidate_words(blobs['CANDIDATE_FROZEN.safetensors'])
    values=q+lambdas+rhs+base+lower+upper
    D=1
    for value in values:D=math.lcm(D,value.denominator)
    prefix=common(D,q,base_words,words,lower_words,upper_words,lambdas,ACTIVE)
    need(len(arrays['hidden49'])==1387*392 and len(arrays['comparison_rows'])==TOTAL_CONSTRAINTS*20,'raw array extents')
    masks=arrays['masks'];labels=arrays['desired_actions']
    need(all(x in (0,1) for x in masks) and all(x<6 for x in labels),'literal masks and labels')
    def mask_at(pos):
        return sum(int(masks[pos*6+j])<<j for j in range(6))
    rows=[]
    for gid,record in enumerate(struct.iter_unpack('<5i',arrays['comparison_rows'])):
        pos,w,u,target,strict=record
        need(0<=pos<1387 and 0<=w<6 and 0<=u<6 and w!=u and target in (0,1) and strict in (0,1),'comparison metadata')
        need(w==labels[pos] and (1<=w<=3 or 1<=u<=3) and masks[pos*6+w] and masks[pos*6+u],'comparison row identity')
        reserve=compiled['reserves'][gid]
        need({k:reserve[k] for k in ('row','position','winner','loser','target','strict')}==
             {'row':gid,'position':pos,'winner':w,'loser':u,'target':bool(target),'strict':bool(strict)},'saved reserve row metadata')
        h=arrays['hidden49'][pos*392:(pos+1)*392]
        rows.append(row_bytes(gid,mask_at(pos),w,u,h,rhs[gid],D))
    fixed=[]
    for record in compiled['fixed_comparisons']:
        need(type(record) is list and len(record)==5,'fixed comparison schema')
        pos,w,u,saved_gap,strict=record
        need(type(pos) is int and 0<=pos<1387 and w in (0,4,5) and u in (0,4,5) and w!=u
             and strict is (u<w),'fixed metadata and first-index tie rule')
        need(w==labels[pos] and masks[pos*6+w] and masks[pos*6+u],'fixed row identity')
        qw,qu=[arrays['BP4_q'][pos*48+a*8:pos*48+a*8+8] for a in (w,u)]
        fw,fu=[struct.unpack('<d',x)[0] for x in (qw,qu)]
        need(math.isfinite(fw) and math.isfinite(fu),'finite saved fixed words')
        # This only checks equality of two encodings of the already frozen gap.
        # Its sign and strict/weak acceptance are decided by HIA, never here.
        need(F(fw)-F(fu)==exact_record(saved_gap),'fixed saved gap representation identity')
        fixed.append(struct.pack('<3Q',mask_at(pos),w,u)+qw+qu)
    core=header(1,ACTIVE_COUNT,0)+prefix+b''.join(rows[i] for i in ACTIVE)+b''.join(fixed)
    wires=[('core',core)]
    for start,count in [(0,1024),(1024,1024),(2048,1024),(3072,351)]:
        wires.append(('rows_'+str(start),header(2,count,start)+prefix+b''.join(rows[start:start+count])))
    need([len(raw) for _,raw in wires]==[95760,768320,768320,768320,294528],'exact five wire extents')
    denom_v2=(D&-D).bit_length()-1
    return wires,{'schema':'hepta.hia-exact-kkt.normalization.v1','input_sha256':{name:sha(raw) for name,raw in sorted(blobs.items())},
        'common_denominator_bits':D.bit_length(),'common_denominator_v2':denom_v2,
        'common_denominator_decimal_ascii_sha256':sha(str(D).encode()),
        'common_prefix_sha256':sha(prefix),'active_rows':ACTIVE,'H_binary_grid_scale':H_SCALE,
        'all_input_magnitudes_bound_bits':INPUT_BITS,'mag_capacity_bits':MAG_LIMBS*64,
        'original_candidate_sha256':sha(blobs['CANDIDATE_FROZEN.safetensors']),
        'original_direct_planning_gate':False,'original_gate_modified':False,
        'host_identity_comparisons':{'editable_metadata':3423,'fixed_gap_encoding':1138},
        'actual_host_inequality_decisions':0,'actual_host_stationarity_checks':0,'actual_host_RN32_checks':0,
        'new_Gram_or_objective_checks':0,'new_exact_solves':0,'new_Actor':0,'new_DP':0,
        'planned_native_core_calls':1,'planned_native_constraint_batch_calls':4,
        'scope':'lossless encoded witness; native proof decision remains pending'}

