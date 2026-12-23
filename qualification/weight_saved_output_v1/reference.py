"""Independent exact integer decoder of future saved outputs; never invokes HIA.
F32 ordering uses exact integers in units 2^-149, not the HIA order-key transform.
"""
import struct
from contract import *
def word(raw,offset):return int.from_bytes(raw[offset:offset+4],"little")
def finite(bits):return (bits&0x7f800000)!=0x7f800000
def exact149(bits):
    if not finite(bits):raise ValueError("nonfinite")
    exponent=(bits>>23)&255; mantissa=bits&0x7fffff
    value=mantissa if exponent==0 else ((mantissa|(1<<23))<<(exponent-1))
    return -value if bits>>31 else value
def first_argmax(raw,offset):
    values=[exact149(word(raw,offset+4*j)) for j in range(7)]
    return max(range(7),key=lambda j:values[j])
def error_tag(reason,row=0,channel=0,index=0,arm=0):
    assert 0<=reason<256 and 0<=row<256 and 0<=channel<16 and 0<=index<256 and arm in (0,1)
    return reason|(row<<8)|(channel<<16)|(index<<20)|(arm<<28)
def analyze(raw,*,capacity=OUTPUT_BYTES,workspace_size=WORKSPACE_BYTES):
    """Pure declared reference, only called by future byte fixture preparation/reader."""
    if workspace_size!=WORKSPACE_BYTES:return {"status":1,"valid_data":False}
    if capacity!=OUTPUT_BYTES:return {"status":2,"valid_data":False}
    if len(raw)!=SOURCE_BYTES:return {"status":3,"valid_data":False}
    norm=word(raw,19976)
    if norm>1:return {"status":4,"valid_data":False}
    original,candidate=raw[:N],raw[N:2*N]
    if any(not finite(word(original,j)) for j in range(A_START,A_END,4)):return {"status":5,"valid_data":False}
    if original[:A_START]!=candidate[:A_START] or original[A_END:]!=candidate[A_END:]:return {"status":6,"valid_data":False}
    if any(not finite(word(candidate,j)) for j in range(A_START,A_END,4)):return {"status":7,"valid_data":False}
    for j,wanted in enumerate(HEADER):
        if word(raw,19980+4*j)!=wanted:return {"status":9|(j<<8),"valid_data":False}
    for i in range(72):
        fit=i<32
        base=FIT_START+FIT_STRIDE*i if fit else GUARD_START+GUARD_STRIDE*(i-32)
        for arm in (0,1):
            if word(raw,base+4*arm)!=i:return {"status":error_tag(10,i,3,0,arm),"valid_data":False}
        if fit and word(raw,base+8)>=7:return {"status":error_tag(11,i,3),"valid_data":False}
        mask0=12 if fit else 8
        for j in range(16):
            if raw[base+mask0+j]!=(0 if j%8==7 else 1):
                return {"status":error_tag(12,i,3,j%8,j//8),"valid_data":False}
        v0,width=(28,7) if fit else (24,16)
        for j in range(2*width):
            bits=word(raw,base+v0+4*j)
            if not finite(bits):
                k=j%width;channel=0 if k<7 else 1 if k<14 else 2
                at=k-(0 if channel==0 else 7 if channel==1 else 14)
                return {"status":error_tag(13,i,channel,at,j//width),"valid_data":False}
    bc=cc=0;fit_predictions=[]
    for i in range(32):
        base=FIT_START+FIT_STRIDE*i;target=word(raw,base+8)
        bp=first_argmax(raw,base+28);cp=first_argmax(raw,base+56)
        bc+=int(bp==target);cc+=int(cp==target)
        fit_predictions.append({"index":i,"target":target,"baseline":bp,"candidate":cp})
    first=640;bb=cb=0
    for i in range(40):
        base=GUARD_START+GUARD_STRIDE*i
        for j in range(16):
            b,c=word(raw,base+24+4*j),word(raw,base+88+4*j)
            if b!=c and first==640:first=16*i+j;bb,cb=b,c
    gain,guard=cc>bc,first==640;passed=gain and guard
    row=first//16+32
    within=first%16
    channel=3 if guard else 0 if within<7 else 1 if within<14 else 2
    index=7 if guard else within-(0 if channel==0 else 7 if channel==1 else 14)
    quality=(int.from_bytes(b"QSGATE01","little"),1,int(passed),bc,cc,int(gain),int(guard),
      first,row,channel,index,bb,cb,1728,640,0)
    changed=sum(original[j:j+4]!=candidate[j:j+4] for j in range(A_START,A_END,4))
    return {"status":14 if passed else 8,"valid_data":True,"quality_words":quality,
      "quality":dict(zip(Q_FIELDS,quality)),"fit_predictions":fit_predictions,"changed_A_words":changed,
      "norm_saved_flag":norm,"subset_pass":passed,"full_quality_established":False}
def expected_buffers(raw,*,capacity=OUTPUT_BYTES,workspace_size=WORKSPACE_BYTES):
    result=analyze(raw,capacity=capacity,workspace_size=workspace_size)
    out=bytearray(b"\xa5"*capacity);work=b"\x6d"*workspace_size
    if result["valid_data"]:
        out[QUALITY_START:OUTPUT_BYTES]=struct.pack("<16Q",*result["quality_words"])
        if result["status"]==8:
            header=(int.from_bytes(b"W3ATXN01","little"),8,15,result["norm_saved_flag"],result["changed_A_words"],
              N,A_END-A_START,N,N,N,N,N,A_START,A_END-A_START,SOURCE_BYTES,WORKSPACE_BYTES)
            out[:128]=struct.pack("<16Q",*header)
            original,candidate=raw[:N],raw[N:2*N]
            out[128:10116]=original;out[10116:20104]=candidate;out[20104:30092]=original
            work=original
    return result,bytes(out),work
