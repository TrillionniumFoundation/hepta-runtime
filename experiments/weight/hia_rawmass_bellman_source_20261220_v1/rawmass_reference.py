"""Independent bigint reference for the proposed new target; not yet invoked.

Each F64 is decoded onto the full 2^-1074 integer grid. Products are unrestricted
Python integers, independent of the native 53-bit split multiplication and limbs.
No recursive value evaluation is performed.
"""
import struct
from rawmass_layout import *

def word(data,at):
    return struct.unpack_from('<Q',data,at)[0]

def finite(w):
    return ((w>>52)&2047)!=2047

def grid(w):
    e=(w>>52)&2047
    if e==2047:raise ValueError('finite')
    f=w&((1<<52)-1)
    value=f if e==0 else ((1<<52)|f)<<(e-1)
    return -value if w>>63 else value

def validate(wire,expected,out_len):
    if len(wire)<HEADER_BYTES or len(expected)!=HEADER_BYTES:return 2
    h=struct.unpack_from('<16Q',wire)
    n,e=h[3],h[4]
    if not 0<n<=MAX_N or e>MAX_EDGES:return 2
    fixed={0:MAGIC,1:1,5:NODE_BYTES,6:EDGE_BYTES,7:GRID_SHIFT,8:MAG_LIMBS,
           9:MAX_DEGREE,10:6,11:HEADER_BYTES,12:HEADER_BYTES+NODE_BYTES*n,
           13:output_bytes(n),14:0,15:0}
    if h[2] not in (MODE_LOWER,MODE_UPPER) or any(h[k]!=v for k,v in fixed.items()):return 1
    if len(wire)!=input_bytes(n,e) or out_len!=output_bytes(n):return 2
    if wire[:HEADER_BYTES]!=expected:return 3
    cursor=0
    for i in range(n):
        w,reward,a,mask,tick,start,count,reserved=struct.unpack_from('<8Q',wire,HEADER_BYTES+NODE_BYTES*i)
        if a>=6 or tick>6 or not 0<mask<64 or reserved:return 5
        if ((mask>>a)&1)!=1:return 5
        if not finite(w) or not finite(reward):return 4
        if start!=cursor or cursor>e or count>MAX_DEGREE:return 5
        if count>e-cursor:return 5
        if a in (0,4,5):
            if count!=0:return 5
        else:
            if count==0 or reward!=0:return 5
            seen=False
            for j in range(count):
                mass,fee,child=struct.unpack_from('<3Q',wire,HEADER_BYTES+NODE_BYTES*n+EDGE_BYTES*(cursor+j))
                if not finite(mass) or not finite(fee):return 4
                if grid(mass)<0 or grid(fee)<0:return 4
                if not i<child<n:return 5
                if word(wire,HEADER_BYTES+NODE_BYTES*child+32)!=tick+1:return 5
                seen|=grid(mass)>0
            if not seen:return 5
        cursor+=count
    return 0 if cursor==e else 5

def evaluate(wire,expected,out_len):
    status=validate(wire,expected,out_len)
    if status:return status,None
    h=struct.unpack_from('<16Q',wire)
    mode,n,e=h[2],h[3],h[4]
    out=bytearray(out_len)
    def put(k,value):struct.pack_into('<Q',out,8*k,value)
    for k,value in ((O_MAGIC,OUTPUT_MAGIC),(O_VERSION,1),(O_N,n),(O_E,e),
                    (O_MODE,mode),(O_FIRST_REFUSED,NO_INDEX),(O_GRID_SHIFT,GRID_SHIFT),
                    (O_MAG_LIMBS,MAG_LIMBS)):
        put(k,value)
    refused=negative=positive=zeros=0
    first=NO_INDEX
    final_z=final_product=0
    for i in range(n):
        potential,reward,a,mask,tick,start,count,reserved=struct.unpack_from('<8Q',wire,HEADER_BYTES+NODE_BYTES*i)
        wi=grid(potential)
        if a in (0,4,5):
            z=(grid(reward)-wi)<<1074
            last_product=wi<<1074
        else:
            z=0
            for j in range(count):
                mass,fee,child=struct.unpack_from('<3Q',wire,HEADER_BYTES+NODE_BYTES*n+EDGE_BYTES*(start+j))
                mi=grid(mass)
                wc=grid(word(wire,HEADER_BYTES+NODE_BYTES*child))
                z+=mi*(wc-grid(fee)-wi)
                last_product=mi*wi
        sign=0 if z==0 else 1 if z<0 else 2
        passed=(z>=0 if mode==MODE_LOWER else z<=0)
        if not passed:
            refused+=1
            if first==NO_INDEX:first=i
        negative+=z<0;positive+=z>0;zeros+=z==0
        at=OUTPUT_HEADER_BYTES+OUTPUT_NODE_BYTES*i
        struct.pack_into('<6Q',out,at,i,a,count,sign,int(passed),0)
        out[at+48:at+48+MAG_BYTES]=abs(z).to_bytes(MAG_BYTES,'little')
        final_z,final_product=z,last_product
    for k,value in ((O_ATTEMPTED,n),(O_COMPLETED,n),(O_REFUSED_ROWS,refused),
                    (O_FIRST_REFUSED,first),(O_NEGATIVE,negative),(O_POSITIVE,positive),
                    (O_ZERO,zeros),(O_DONE,1)):
        put(k,value)
    work=OUTPUT_HEADER_BYTES+OUTPUT_NODE_BYTES*n
    for slot,value in ((0,final_z),(1,final_product)):
        at=work+slot*SIGNED_BYTES
        out[at:at+MAG_BYTES]=abs(value).to_bytes(MAG_BYTES,'little')
        struct.pack_into('<Q',out,at+MAG_BYTES,int(value<0))
    return 0,bytes(out)
