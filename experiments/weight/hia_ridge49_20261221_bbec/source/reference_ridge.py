"""Separate scalar Python LDL-transpose reference and exact rational division."""
import math
import struct
from layout import *
from exact_division_reference import exact_quotient, word, value


def reference(raw,initial_work,initial_output):
    if (len(raw),len(initial_work),len(initial_output))!=(INPUT_BYTES,WORK_BYTES,OUTPUT_BYTES):
        return 2,initial_work,initial_output
    if struct.unpack_from('<8Q',raw)!=(RIDGE_MAGIC,1,N,RHS,8,0,0,0):
        return 1,initial_work,initial_output
    data=struct.unpack_from('<'+'d'*(M_WORDS+G_WORDS),raw,RIDGE_HEADER)
    if not all(math.isfinite(x) for x in data):return 3,initial_work,initial_output
    for i in range(N):
        for j in range(i):
            if data[i*N+j]!=data[j*N+i]:return 4,initial_work,initial_output
    work=[0.0]*(WORK_BYTES//8)
    def reject(code):return code,struct.pack('<'+'d'*len(work),*work),initial_output
    for j in range(N):
        for i in range(j,N):
            v=data[i*N+j]
            for k in range(j):
                product=work[i*N+k]*work[j*N+k]
                product=product*work[k*N+k]
                v=v-product
            if not math.isfinite(v):return reject(6)
            if i==j:
                if not v>0:return reject(5)
            else:
                work[WORK_TEMP//8]=v
                v=value(exact_quotient(word(v),word(work[j*N+j])))
                if not math.isfinite(v):return reject(6)
            work[i*N+j]=v
    for i in range(N):
        for r in range(RHS):
            v=data[M_WORDS+i*RHS+r]
            for k in range(i):v=v-work[i*N+k]*work[M_WORDS+k*RHS+r]
            if not math.isfinite(v):return reject(6)
            work[M_WORDS+i*RHS+r]=v
    for i in range(N):
        for r in range(RHS):
            at=M_WORDS+i*RHS+r
            v=value(exact_quotient(word(work[at]),word(work[i*N+i])))
            if not math.isfinite(v):return reject(6)
            work[at]=v
    for i in range(N-1,-1,-1):
        for r in range(RHS):
            v=work[M_WORDS+i*RHS+r]
            for k in range(i+1,N):v=v-work[k*N+i]*work[M_WORDS+k*RHS+r]
            if not math.isfinite(v):return reject(6)
            work[M_WORDS+i*RHS+r]=v
    output=struct.pack('<8Q',RIDGE_OUT_MAGIC,1,N,RHS,8,1,0,0)
    output+=struct.pack('<'+'d'*G_WORDS,*work[M_WORDS:M_WORDS+G_WORDS])
    return 0,struct.pack('<'+'d'*len(work),*work),output
