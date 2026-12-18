"""Synthetic-controls-only unbounded-integer oracle; never called on real proof."""
from fractions import Fraction as F
import math
import struct
from kkt_layout import *

class BadWire(ValueError): pass

def need(value):
    if not value: raise BadWire('invalid ABI')

def u64(data, at): return struct.unpack_from('<Q', data, at)[0]

def integer(data, at):
    mag = int.from_bytes(data[at:at+MAG_BYTES], 'little')
    sign = u64(data, at+MAG_BYTES)
    need(mag < 1 << INPUT_BITS and sign in (0,1) and (mag != 0 or sign == 0))
    return -mag if sign else mag

def f32(word):
    need(0 <= word <= 0xffffffff and (word & 0x7fffffff) <= 0x3f800000)
    return F(struct.unpack('<f', struct.pack('<I', word))[0])

def f64(word):
    value = struct.unpack('<d', struct.pack('<Q', word))[0]
    need(math.isfinite(value)); return F(value)

def round_word(value):
    """Direct integer quotient/remainder RN32; native uses midpoint intervals."""
    if not value: return 0
    sign = int(value < 0); n = abs(value.numerator); d = value.denominator
    exponent = n.bit_length() - d.bit_length()
    if (n < d << exponent if exponent >= 0 else n << -exponent < d): exponent -= 1
    step = max(exponent - 23, -149)
    a, b = (n, d << step) if step >= 0 else (n << -step, d)
    mantissa, remainder = divmod(a, b)
    mantissa += int(2*remainder > b or (2*remainder == b and mantissa & 1))
    if not mantissa: return sign << 31
    if mantissa == 1 << 24: mantissa >>= 1; step += 1
    exponent = mantissa.bit_length() - 1 + step
    if exponent > 127: return (sign << 31) | 0x7f800000
    if exponent >= -126:
        need(mantissa.bit_length() == 24)
        return (sign << 31) | ((exponent+127) << 23) | (mantissa - (1 << 23))
    need(step == -149 and mantissa < 1 << 23)
    return (sign << 31) | mantissa

def structural(data, output_bytes):
    need(HEADER_BYTES <= len(data) <= EXPORT_BOUND and output_bytes == OUTPUT_BYTES)
    h = struct.unpack_from('<16Q', data)
    magic, version, mode, n, total, start, dim, features, active_n, width, bits, workspace, fixed, scale, r0, r1 = h
    need((magic,version,total,dim,features,active_n,width,bits,workspace,fixed,scale,r0,r1) ==
         (MAGIC,1,TOTAL_CONSTRAINTS,DIM,FEATURES,ACTIVE_COUNT,SIGNED_BYTES,INPUT_BITS,WORKSPACE_BYTES,TOTAL_FIXED,H_SCALE,0,0))
    need(mode in (1,2) and 1 <= n <= MAX_BATCH_ROWS and start <= TOTAL_CONSTRAINTS)
    need((n == 4 and start == 0 and len(data) == CORE_INPUT_BYTES) if mode == 1 else (start+n <= TOTAL_CONSTRAINTS and len(data) == COMMON_BYTES+n*ROW_BYTES))
    D = integer(data,D_AT); need(D > 0 and D % (1 << 150) == 0)
    q = [F(integer(data,Q_AT+i*SIGNED_BYTES),D) for i in range(DIM)]
    arrays = [[u64(data,at+i*8) for i in range(DIM)] for at in (BASE_WORDS_AT,CANDIDATE_WORDS_AT,LOWER_WORDS_AT,UPPER_WORDS_AT)]
    base, words, lower, upper = arrays
    values = [[f32(word) for word in arr] for arr in arrays]
    lambdas = [F(integer(data,LAMBDA_AT+i*SIGNED_BYTES),D) for i in range(4)]
    need(all(x >= 0 for x in lambdas))
    active = list(struct.unpack_from('<4Q',data,ACTIVE_IDS_AT)); need(active == sorted(set(active)) and 0 <= active[0] <= active[-1] < TOTAL_CONSTRAINTS)
    rows = []
    for i in range(n):
        at=COMMON_BYTES+i*ROW_BYTES; gid,mask,w,u=struct.unpack_from('<4Q',data,at)
        need(gid == (active[i] if mode == 1 else start+i) and 0 < mask < 64 and 0 <= w < 6 and 0 <= u < 6 and w != u)
        need((1 <= w <= 3 or 1 <= u <= 3) and mask & (1 << w) and mask & (1 << u))
        raw=struct.unpack_from('<49Q',data,at+ROW_H_AT); hidden=[f64(v) for v in raw]
        need(raw[-1] == 0x3ff0000000000000 and all(abs(v) <= 1 and (1 << H_SCALE) % v.denominator == 0 for v in hidden))
        rhs=F(integer(data,at+ROW_RHS_AT),D); rows.append((gid,w,u,hidden,rhs))
    fixed_rows=[]
    if mode == 1:
        for i in range(TOTAL_FIXED):
            at=COMMON_BYTES+4*ROW_BYTES+i*FIXED_ROW_BYTES; mask,w,u,qw,qu=struct.unpack_from('<5Q',data,at)
            need(0 < mask < 64 and w in (0,4,5) and u in (0,4,5) and w != u and mask & (1 << w) and mask & (1 << u))
            fixed_rows.append((w,u,f64(qw),f64(qu)))
    return mode,n,start,q,values[0],words,values[2],values[3],lambdas,active,rows,fixed_rows

def decision(data, output_bytes=OUTPUT_BYTES):
    try:
        mode,n,start,q,base,words,lower,upper,lambdas,active,rows,fixed=structural(data,output_bytes)
    except (BadWire,ValueError,struct.error,OverflowError): return {'pass':False,'structural_refusal':True}
    delta=[x-y for x,y in zip(q,base)]
    def dense(row):
        _,w,u,h,_=row;a=[F(0)]*DIM
        for action,sign in ((w,1),(u,-1)):
            if 1 <= action <= 3:
                for j,value in enumerate(h):a[(action-1)*49+j]+=sign*value
        return a
    feasible=True
    for row in rows:
        value=sum((a*d for a,d in zip(dense(row),delta)),F(0))
        feasible=feasible and (value == row[4] if row[0] in active else value >= row[4])
    if mode == 1:
        active_dense=[dense(row) for row in rows]
        station=[sum((l*a[j] for l,a in zip(lambdas,active_dense)),F(0)) for j in range(DIM)]
        feasible = feasible and station == delta and all(lo <= x <= hi for lo,x,hi in zip(lower,q,upper))
        feasible = feasible and [round_word(x) for x in q] == words
        feasible = feasible and all(qw > qu if u < w else qw >= qu for w,u,qw,qu in fixed)
    return {'pass':bool(feasible),'structural_refusal':False,'mode':mode,'n':n,'start':start}
