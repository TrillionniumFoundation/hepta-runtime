"""Independent exhaustive Fraction oracle for the finite native synthesis API."""
from fractions import Fraction as F
from itertools import product
import math
import struct


def value(word):
    x=struct.unpack('<f',struct.pack('<I',word))[0]
    if not math.isfinite(x):return None
    q=F(x)
    if abs(q)>4 or (q*2**26).denominator!=1:return None
    return q


def frame(words,coefficient,targets,budget,u=0,v=1,radius=2):
    n,m=len(words),len(coefficient)
    if not 2<=n<=8 or not 0<=m<=8 or len(targets)!=m:raise ValueError('frame shape')
    image=bytearray(176);image[:5]=bytes((n,m,u,v,radius))
    image[8:16]=int(budget).to_bytes(8,'little')
    image[16:48]=struct.pack('<8I',*(list(words)+[0]*(8-n)))
    image[48:112]=bytes([8]*64)
    for i,row in enumerate(coefficient):
        if len(row)!=n:raise ValueError('coefficient shape')
        image[48+8*i:48+8*i+n]=bytes(c+8 for c in row)
    for i,target in enumerate(targets):image[112+8*i:120+8*i]=(target+2**34).to_bytes(8,'little')
    return bytes(image)


def evaluate(image):
    if len(image)!=176:return 1,None
    n,m,u,v,radius=image[:5]
    budget=int.from_bytes(image[8:16],'little')
    if not(2<=n<=8 and m<=8 and u<v<n and radius<=4 and budget<=2**59):return 1,None
    words=list(struct.unpack('<8I',image[16:48]));base=[value(w) for w in words[:n]]
    if any(x is None for x in base) or abs(base[u])<F(1,8) or abs(base[v])<F(1,8):return 2,None
    coefficients=[[image[48+8*i+j]-8 for j in range(n)] for i in range(m)]
    targets=[int.from_bytes(image[112+8*i:120+8*i],'little')-2**34 for i in range(m)]
    if any(abs(c)>8 for row in coefficients for c in row) or any(abs(t)>2**34 for t in targets):return 3,None
    feasible=[]
    for da,db in product(range(-radius,radius+1),repeat=2):
        candidate=words.copy();candidate[u]+=da;candidate[v]+=db
        w=[value(x) for x in candidate[:n]]
        if any(x is None for x in w):continue
        norm=sum((x*x for x in w),F())
        if norm>F(budget,2**52):continue
        if any(sum((c*x for c,x in zip(row,w,strict=True)),F())!=F(t,2**26)
               for row,t in zip(coefficients,targets,strict=True)):continue
        distance=sum(((x-y)**2 for x,y in zip(w,base,strict=True)),F())
        feasible.append((norm,distance,candidate[u],candidate[v],candidate))
    visited=(2*radius+1)**2
    if not feasible:return 6,{'metrics':[0,0,visited,0],'words':words}
    norm,distance,_,_,chosen=min(feasible)
    assert (norm*2**52).denominator==(distance*2**52).denominator==1
    return 0,{'metrics':[int(norm*2**52),int(distance*2**52),visited,len(feasible)],'words':chosen}
