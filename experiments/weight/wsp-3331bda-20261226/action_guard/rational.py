"""Independent checks. No subroutines from the HIA emitter are needed."""
from fractions import Fraction as F
from functools import lru_cache
from math import ceil,exp,factorial
from struct import pack
import ctypes as C

S=1<<44
u=F(1,1<<53)
delta=F(1,S)
eta=F(1,1<<1075)


def check(test,name):
    if not test:
        raise AssertionError(name)


def constants():
    # Multiplication, arbitrary summation trees, at most one rounding for a fused term.
    check((1+u)**50-1<51*u,'leaf error')
    check(100*eta*(1+u)**50*S<1,'absolute error')
    check(50+51*50*u+1+1<53,'outward affine radius')
    cap=(49*4+1)*1024
    radius=53+cap//8
    check((cap*S+radius)<(1<<62),'centered magnitude')
    # Floating sigmoid error under the stated exp contract.
    t=sum(F(1,factorial(i)) for i in range(15))
    check(t+F(2,factorial(15))<F(272,100),'e upper')
    check(F(272,100)**700<2**1011,'exp range')
    check((1+u)/((1-u)*(1-delta))-1<2*delta and
          1-(1-u)/((1+u)*(1+delta))<2*delta,'relative sigmoid')
    check(4*delta+u+eta+delta<6*delta,'score rounding and clipping')
    # HIA approximation error in units of delta.
    check(sum(F(32**i,factorial(i)) for i in range(80))>2**45,'saturation')
    check(S<factorial(17) and t+F(1,factorial(15))<3,'polynomial approximation')
    approx=5
    for _ in range(5):
        approx=2*approx+1
    approx=2*approx+1+1
    check(approx==384 and approx+6<512,'nonlinear margin')
    width=max(2*radius,radius+2*(approx+512))
    gap=2**19-2*width
    check(gap>0,'separation')
    return dict(maximum_abs_affine=cap,maximum_radius=radius,nonlinear_approximation=approx,
                rounding_budget=6,nonlinear_padding=512,maximum_action_width=width,
                guaranteed_lower_bound_at_2m25=gap)


@lru_cache(maxsize=8192)
def reference(v):
    # Enclose S*tanh(v/(2*S)). Direct *positive* Taylor terms at full x.
    if v<0:
        lo,hi=reference(-v)
        return -hi,-lo
    if v>=32*S:
        return F(S-1),F(S)
    x=F(v,S)
    p=t=F(1)
    for k in range(1,129):
        t=t*x/k
        p+=t
    q=p+(t*x/129)/(1-x/130)
    lo,hi=S*(p-1)/(p+1),S*(q-1)/(q+1)
    check(hi-lo<delta,'reference series width')
    return lo,hi


def audit(w,x,b,row):
    max_error=0
    width=0
    for c,intercept,bounds in zip(w,b,row['affine']):
        terms=[F(a)*F(h)*S for a,h in zip(c,x)]+[F(intercept)*S]
        low,high=bounds
        check(low<=sum(terms)<=high,'exact affine')
        center=sum(int(v) for v in terms)
        radius=53+sum(abs(int(v)) for v in terms)//(1<<47)
        check((center-radius,center+radius)==bounds,'decoded product truncation')
        width=max(width,high-low)
    for t,v in zip(row['affine'][3],(row['actions'][5][0]+512,row['actions'][5][1]-512)):
        a,d=reference(t)
        err=ceil(max(abs(v-a),abs(v-d)))
        check(err<=384,'endpoint analytic error')
        max_error=max(max_error,err)
    # Full score interval includes the real and the stipulated extended envelope.
    a,d=row['affine'][3]
    low,high=row['actions'][5]
    check(low<=reference(a)[0]-6 and reference(d)[1]+6<=high,'nonlinear envelope')
    width=max(width,high-low)
    check(width<=50538,'maximum width')
    return max_error,width


def _fused():
    # An independent hardware/library path only for the synthetic oracle.
    f=C.CDLL('libm.so.6').fma
    f.argtypes=[C.c_double]*3
    f.restype=C.c_double
    return f


fma=_fused()
ORDERS=('left','right','pairs','fused')


def dot(w,x,b,order):
    if order=='fused':
        acc=b
        for a,h in zip(w,x):
            acc=fma(a,h,acc)
        return acc
    terms=[a*h for a,h in zip(w,x)]+[b]
    if order=='pairs':
        while len(terms)>1:
            terms=[a+h for a,h in zip(terms[::2],terms[1::2])]+(terms[-1:] if len(terms)%2 else [])
        return terms[0]
    if order=='right':
        terms.reverse()
    acc=0.
    for y in terms:
        acc+=y
    return acc


def readback(w,x,b,order):
    v=[dot(c,x,intercept,order) for c,intercept in zip(w,b)]
    p=1./(1.+exp(-max(-700.,min(700.,v[3]))))
    return [*v,2.*p-1.]


def observed(row,v):
    for y,(lo,hi) in zip(v,row['affine']+[row['actions'][5]]):
        check(lo<=F(y)*S<=hi,'observed binary64 interval')
    a=[0.,*v[:3],-v[4],v[4]]
    other=[i for i in range(6) if row['mask'] & (1<<i) and i!=row['target']]
    if other:
        gap=S*(F(a[row['target']])-max(F(a[i]) for i in other))
        check(row['gap_units']<=gap<=row['gap_upper_units'],'observed margin')
    return pack('<5d',*v)
