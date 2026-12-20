"""Wire custody and packing only. No model, solver, compiler or native loading."""
import hashlib
import struct
from common_layout import *

BINDING_NAMES=('contract_sha256','scores_sha256','actions_sha256',
               'owner_schema_sha256','checkpoint_sha256')
U64=(1<<64)-1

def projection_sha256(body):
    if len(body)%ROW_BYTES or len(body)>MAX_STATES*ROW_BYTES:
        raise ValueError('canonical row-body shape')
    scores=hashlib.sha256();actions=hashlib.sha256()
    for start in range(0,len(body),ROW_BYTES):
        row=body[start:start+ROW_BYTES]
        identity=row[:24]
        scores.update(identity+row[64:112])
        actions.update(identity+row[24:48]+row[112:160])
    return {'scores_sha256':scores.hexdigest(),'actions_sha256':actions.hexdigest()}

def pack_rows(rows):
    if len(rows)>MAX_STATES:
        raise ValueError('state budget exceeded')
    result=bytearray()
    for i,row in enumerate(rows):
        scores=list(row['score_words']);margins=list(row['margin_words'])
        ranks=list(row['tie_ranks'])
        if len(scores)!=6 or len(margins)!=6 or sorted(ranks)!=list(range(6)):
            raise ValueError('row shape or tie permutation')
        sid=row['state_id']
        if not isinstance(sid,int) or isinstance(sid,bool) or not 0<=sid<(1<<128):
            raise ValueError('128-bit state ID')
        values=[i,sid&U64,sid>>64,row['legal_mask'],row['target'],
                sum(r<<(3*j) for j,r in enumerate(ranks)),0,0]+scores+margins
        if any(type(v) is not int or not 0<=v<=U64 for v in values):
            raise ValueError('word outside u64')
        result.extend(struct.pack('<20Q',*values))
    return bytes(result)

def pack_wire(rows,bindings,nonnegative=False):
    if type(nonnegative) is not bool:
        raise ValueError('explicit boolean domain flag')
    body=pack_rows(rows)
    actual=projection_sha256(body)
    for name,digest in actual.items():
        if bindings[name]!=digest:
            raise ValueError('frozen '+name+' does not match canonical rows')
    digests=[]
    for name in BINDING_NAMES:
        text=bindings[name]
        if not isinstance(text,str) or len(text)!=64 or any(c not in '0123456789abcdef' for c in text):
            raise ValueError('canonical SHA-256 commitment')
        digests.append(bytes.fromhex(text))
    digests.append(hashlib.sha256(body).digest())
    header=struct.pack('<8Q',MAGIC,1,len(rows),ROW_BYTES,OUTPUT_BYTES,int(nonnegative),1,0)+b''.join(digests)
    assert len(header)==HEADER_BYTES
    wire=header+body
    return wire,header,{'wire_bytes':len(wire),'wire_sha256':hashlib.sha256(wire).hexdigest(),
        'expected_header_sha256':hashlib.sha256(header).hexdigest(),
        'rows_sha256':hashlib.sha256(body).hexdigest(),
        'binding_scope':'owner-frozen file commitment; not self-authenticating or a model-quality certificate'}

def verify_frozen_wire(wire,expected_header,expected_wire_sha256):
    if len(expected_header)!=HEADER_BYTES or not HEADER_BYTES<=len(wire)<=MAX_INPUT_BYTES:
        raise ValueError('wire dimensions')
    if wire[:HEADER_BYTES]!=expected_header:
        raise ValueError('independently frozen expected header mismatch')
    if hashlib.sha256(wire).hexdigest()!=expected_wire_sha256:
        raise ValueError('full frozen wire SHA mismatch')
    if wire[224:256]!=hashlib.sha256(wire[HEADER_BYTES:]).digest():
        raise ValueError('row-body commitment mismatch')
    columns=projection_sha256(wire[HEADER_BYTES:])
    if wire[96:128].hex()!=columns['scores_sha256'] or wire[128:160].hex()!=columns['actions_sha256']:
        raise ValueError('saved score/action column commitment mismatch')
    return True

def read_rows(wire):
    header=struct.unpack('<8Q',wire[:64])
    n=header[2]
    if len(wire)!=HEADER_BYTES+n*ROW_BYTES or n>MAX_STATES:
        raise ValueError('row length or budget')
    rows=[]
    for i in range(n):
        w=struct.unpack_from('<20Q',wire,HEADER_BYTES+i*ROW_BYTES)
        rows.append({'ordinal':w[0],'state_id':w[1]+(w[2]<<64),
            'legal_mask':w[3],'target':w[4],
            'tie_ranks':[(w[5]>>(3*j))&7 for j in range(6)],
            'score_words':w[8:14],'margin_words':w[14:20]})
    return rows,bool(header[5]&1)

def read_signed(raw,offset):
    value=int.from_bytes(raw[offset:offset+MAG_BYTES],'little')
    sign=struct.unpack_from('<Q',raw,offset+MAG_BYTES)[0]
    if sign>1 or (value==0 and sign!=0):
        raise ValueError('noncanonical signed magnitude')
    return -value if sign else value

def decode_result(raw,expected_header,return_word):
    if return_word!=0:
        raise ValueError('native refusal; output is not a certificate')
    if len(raw)!=OUTPUT_BYTES or len(expected_header)!=HEADER_BYTES:
        raise ValueError('output dimensions')
    h=struct.unpack_from('<96Q',raw,0)
    if h[O_MAGIC]!=SUCCESS_MAGIC or h[O_VERSION]!=1 or raw[512:768]!=expected_header:
        raise ValueError('completion or binding mismatch')
    if any(raw[WORKSPACE_AT:WORKSPACE_AT+WORKSPACE_BYTES]) or any(h[38:64]):
        raise ValueError('uncleared scratch or reserved output')
    n=h[O_STATES]
    if n>MAX_STATES or h[O_COMPARISONS]>5*n or h[O_F32_SEARCH_STEPS]>64:
        raise ValueError('output budget violation')
    if any(raw[FAILMAP_AT+8*n:]):
        raise ValueError('unused failure-map tail is not zero')
    lower=read_signed(raw,slot(L_SLOT))
    upper=read_signed(raw,slot(U_SLOT))
    failure_map=struct.unpack_from('<'+str(n)+'Q',raw,FAILMAP_AT) if n else ()
    if any(x&~127 for x in failure_map):
        raise ValueError('failure bitmap has unknown bits')
    return {'header_words':h[:38],'lower_numerator':lower if h[O_L_PRESENT] else None,
        'upper_numerator':upper if h[O_U_PRESENT] else None,'scale_exponent':SCALE_EXPONENT,
        'lower_open':bool(h[O_L_OPEN]),'upper_open':bool(h[O_U_OPEN]),
        'failure_map':failure_map,'real_contract_feasible':bool(h[O_REAL_FEASIBLE]),
        'f32_interval_status':h[O_F32_INTERVAL_STATUS],
        'f32_report_is_interval_only':True,'model_or_NDU_claim':False}
