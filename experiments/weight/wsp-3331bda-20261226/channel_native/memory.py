"""FP32 buffer to certified probability matrix. No file output, external calls or model activation."""
from fractions import Fraction as F
from importlib.util import spec_from_file_location,module_from_spec
from operator import index
import math,struct
from common import HERE,D,Q,S,G,C,N,PARENT,words
from engine import packet,reverse,require
from adapter import adapt,encode_inputs
from oracle import exact
import emit


def interpreter():
    spec=spec_from_file_location('channel_interpreter',HERE.parent/'wb_native'/'interpreter.py')
    interpreter=module_from_spec(spec)
    spec.loader.exec_module(interpreter)
    source=(HERE/'channel.hia').read_bytes()
    require(source==emit.generate(),'HIA source')
    return interpreter.parse(source)


def residual(A,B,M):
    return [[sum(A[i][k]*M[k][j] for k in range(C))-B[i][j]*Q for j in range(C)] for i in range(C)]


def from_fp32(payload,labels,ops=None):
    """Read 224 little-endian FP32 words in row-major order. Normalize each row by its exact total."""
    if not __debug__:
        raise RuntimeError('assertions required')
    src=memoryview(payload).cast('B')
    require(src.nbytes==N*C*4,'expected a 32 by 7 little-endian FP32 array')
    targets=[index(y) for y in labels]
    require(len(targets)==N and all(0<=y<C for y in targets),'expected 32 labels indexed from zero')
    records=[]
    original=[]
    renorm=F(0)
    for point,y in zip(struct.iter_unpack('<7f',src),targets,strict=True):
        require(all(math.isfinite(v) and v>=0 for v in point),'nonfinite or negative probability')
        row=list(map(F,point))
        total=sum(row)
        require(total>0,'zero mass')
        renorm=max(renorm,abs(total-1))
        records.append((row,y))
        original.append(([D*v/total for v in row],y))
    if ops is None:
        ops=interpreter()
    plan=adapt(ops,records)
    quantized,_=encode_inputs(records)
    A,B,*_=exact(quantized)
    M=plan['M']
    grid=residual(A,B,M)
    for j in range(C):
        bound=sum(math.ceil(16*abs(row[j])) for row in grid)
        require(bound==plan['norms'][j],'grid equation residual')
    A,B,ideal,d,s,T,pi,_=exact(original)
    actual=residual(A,B,M)
    low,high,used=plan['s']
    require(0<=used<=low and F(low,S)<=s<=F(high,S)<=1,'maximum scale')
    candidate,_=packet(ops,PARENT,plan['q'])
    require(reverse(ops,PARENT,plan['q'],candidate)==PARENT,'in-memory reversal')
    blob=candidate[-196:]
    matrix=[list(row) for row in struct.iter_unpack('<7f',blob)]
    maximum=F(0)
    slack=F(1)
    for i,row in enumerate(matrix):
        require(sum(map(F,row))==1,'probability mass')
        for j,v in enumerate(row):
            require(F(v)*G==plan['q'][i][j] and F(v)>=pi[j]/8,'readback, lower bound')
            require(abs(d[i][j]*Q-plan['d'][i][j])<=plan['err'],'direction bound')
            e=abs(F(v)-T[i][j])
            require(e*Q<=plan['bound'][i][j],'vertex enclosure')
            maximum=max(maximum,e)
            slack=min(slack,F(v)-pi[j]/8)
    return dict(matrix=matrix,fp32=blob,prior=list(map(float,pi)),scale=float(s),applied=used/S,
        scale_interval=(low/S,high/S),normalization_change=float(renorm),
        grid_residual_bound=[n/Q for n in plan['norms']],
        equation_residual_max=float(max(abs(x) for row in actual for x in row)/Q),
        direction_upper=plan['err']/Q,maximum_error=float(maximum),error_upper=plan['limit']/Q,
        min_floor_slack=float(slack),input_extra=plan['input_extra']/Q,
        within_numeric_budget=plan['limit']<=Q//512)
