"""Independent arbitrary-precision reference; no floating or native evaluation."""
import struct
from secant_layout import *
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def finite(w):return ((w>>52)&2047)!=2047
def integer(w):
    if not finite(w):raise ValueError("finite F64 required")
    exponent=(w>>52)&2047;fraction=w&((1<<52)-1)
    mag=fraction if exponent==0 else ((1<<52)|fraction)<<(exponent-1)
    return -mag if w>>63 else mag
def sign(v):return 0 if v==0 else (1 if v<0 else 2)
def size(n,e):return 640+40*n+16*e+1680
def validate(wire,expected,out_size):
    if type(wire) is not bytes or type(expected) is not bytes:raise TypeError("immutable bytes")
    if not 384<=len(wire)<=MAX_INPUT_BYTES or len(expected)!=384:return 2,None
    h=struct.unpack_from("<16Q",wire)
    fixed={0:MAGIC,1:1,4:96,5:32,8:1,9:1,11:0,12:1,13:0,14:0,15:0}
    if any(h[k]!=v for k,v in fixed.items()):return 1,None
    n,e=h[2],h[3]
    if not (1<=n<=4096 and e<=16384 and h[7]<=n and h[10]==n):return 2,None
    if len(wire)!=384+96*n+32*e or out_size!=size(n,e) or h[6]!=out_size:return 2,None
    if wire[:384]!=expected:return 3,None
    cursor=0;roots=0;nodes=[]
    for i in range(n):
        a=struct.unpack_from("<12Q",wire,384+96*i)
        first,degree,root=a[3],a[4],a[5]
        if not (a[0]==i and a[11]==0 and first==cursor and degree<=e and root<=2):return 5,None
        end=first+degree
        if end>e:return 5,None
        for k in (6,7,8,9,10):
            if not finite(a[k]):return 4,None
        roots+=root!=0;previous_y=a[9];previous_child=0;children=[]
        for ordinal in range(degree):
            child,index,before,after=struct.unpack_from("<4Q",wire,384+96*n+32*(first+ordinal))
            if not (child>i and child<n and index==ordinal):return 5,None
            if ordinal and child<=previous_child:return 5,None
            if before!=previous_y:return 5,None
            if not finite(before) or not finite(after):return 4,None
            children.append((child,before,after));previous_child=child;previous_y=after
        if previous_y!=a[10]:return 5,None
        nodes.append((a,children));cursor=end
    if cursor!=e or roots!=h[7]:return 5,None
    return 0,(h,nodes)

def reference(wire,expected,out_size):
    code,parsed=validate(wire,expected,out_size)
    if code:return code,None
    h,nodes=parsed;n,e=h[2],h[3];out=bytearray(out_size);head=[0]*32
    head[1:4]=[1,n,e];head[15]=34;head[16:18]=[NO_INDEX,NO_INDEX]
    node=[[0]*5 for _ in nodes];edge=[[0]*2 for _ in range(e)]
    values=[tuple(integer(a[k]) for k in (6,7,8,9,10)) for a,_ in nodes]
    def first(i,j):
        if head[16]==NO_INDEX:head[16],head[17]=i,j
    for i,((a,_),(v0,v1,f0,y0,yd)) in enumerate(zip(nodes,values)):
        forcing=y0+v1-yd-v0;delta=v1-v0
        node[i][0]=int(forcing<0);node[i][1]=sign(delta);node[i][2]=sign(forcing)
        node[i][4]=sign(y0-f0)|(sign(v0-f0)<<2)|(sign(v1-yd)<<4)
        head[6]+=forcing<0;head[20]+=forcing>0;head[4]+=1
        if forcing<0:first(i,NO_INDEX)
    for i,(a,children) in enumerate(nodes):
        for j,(child,before,after) in enumerate(children):
            index=a[3]+j;dv=values[child][1]-values[child][0];df=integer(after)-integer(before)
            zero_bad=dv==0 and df!=0
            sign_bad=dv!=0 and df!=0 and ((dv<0)!=(df<0))
            bad=zero_bad or sign_bad
            positive=dv!=0 and df!=0 and ((dv<0)==(df<0))
            edge[index]=[int(zero_bad)|2*int(sign_bad),int(positive)]
            node[i][0]|=2*int(bad)
            head[7]+=bad;head[21]+=positive;head[18]+=dv==0;head[5]+=1
            head[19]+=dv==0 and nodes[child][0][6]!=nodes[child][0][7]
            if bad:first(i,index)
    for i in range(n-1,-1,-1):
        a,children=nodes[i]
        reach=node[i][2]==2 or any(edge[a[3]+j][1] and node[c][3]
                                  for j,(c,_,_) in enumerate(children))
        delta=values[i][1]-values[i][0]
        bad=delta<0 or bool(reach)!=(delta>0)
        strict=a[5]==2;strict_ok=bool(reach) and delta>0;strict_bad=strict and not strict_ok
        node[i][0]|=4*int(bad)|8*int(strict_bad);node[i][3]=int(reach)
        head[8]+=bad;head[9]+=strict_bad;head[11]+=a[5]!=0
        head[22]+=strict;head[23]+=strict and strict_ok
        if bad or strict_bad:first(i,NO_INDEX)
    head[10]=int(not any(head[k] for k in (6,7,8,9)));head[0]=DONE_MAGIC
    struct.pack_into("<32Q",out,0,*head);out[256:640]=wire[:384]
    for i,row in enumerate(node):struct.pack_into("<5Q",out,640+40*i,*row)
    for i,row in enumerate(edge):struct.pack_into("<2Q",out,640+40*n+16*i,*row)
    return 0,bytes(out)
