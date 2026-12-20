"""Independent Python integer/byte reference for the proposed BF16 ABI.
Not a native fallback. No model arrays, libraries, filesystem mutation or floats.
"""
import struct

MAGIC=int.from_bytes(b"HB16SC01","little")
HEADER=128
MAX_WORDS=32768
MAX_MODEL_WORDS=1<<31

def packet(words,records,*,start=0,total=None,direction=0):
    n=len(words)
    if total is None:total=n
    header=struct.pack("<8Q",MAGIC,1,n,len(records),start,total,direction,0)
    header+=bytes.fromhex("11"*32)+bytes.fromhex("22"*32)
    rows=b"".join(struct.pack("<IHH",*row) for row in records)
    return header+rows+struct.pack("<"+"H"*n,*words)

def evaluate(raw,initial_output):
    unchanged=bytes(initial_output)
    if len(raw)<HEADER:return 1,unchanged
    magic,version,n,k,start,total,direction,reserved=struct.unpack("<8Q",raw[:64])
    if magic!=MAGIC or version!=1 or direction>1 or reserved:return 2,unchanged
    if not(1<=n<=MAX_WORDS and 1<=k<=n and 1<=total<=MAX_MODEL_WORDS
        and start<=total and start+n<=total):return 3,unchanged
    data_start=HEADER+8*k
    if len(raw)!=data_start+2*n or len(unchanged)!=2*n+8*k:return 1,unchanged
    records=[struct.unpack_from("<IHH",raw,HEADER+8*i) for i in range(k)]
    previous=None
    for index,before,after in records:
        if index>=n:return 3,unchanged
        if previous is not None and index<=previous:return 6,unchanged
        previous=index
        if before==after:return 7,unchanged
        if before&0x7f80==0x7f80 or after&0x7f80==0x7f80:return 5,unchanged
        actual=struct.unpack_from("<H",raw,data_start+2*index)[0]
        if actual!=before:return 4,unchanged
    target=bytearray(raw[data_start:])
    for index,before,after in records:struct.pack_into("<H",target,2*index,after)
    undo=b"".join(struct.pack("<IHH",index,after,before) for index,before,after in records)
    return 0,bytes(target)+undo

def inverse_packet(raw,successful_output):
    """Retain original transaction-source and plan commitments.

    The source commitment identifies the transaction's original artifact,
    not the inverse input. An owner must separately check the current edited
    artifact and every inverse-before word.
    """
    header=list(struct.unpack("<8Q",raw[:64]))
    n,k=header[2],header[3];header[6]=1-header[6]
    assert len(successful_output)==2*n+8*k
    return (struct.pack("<8Q",*header)+raw[64:128]
        +successful_output[2*n:]+successful_output[:2*n])

def cases():
    """Seventeen fixed artificial ABI calls, including two forward/undo pairs."""
    out=[]
    def add(name,raw,size,status):
        out.append({"name":name,"packet":raw,"output":bytes([0xa5])*size,"expected_status":status})
    words=[0x3f80,0x8000,0x0001,0,0x0080,0x3f00]
    rows=[(0,0x3f80,0x4000),(1,0x8000,0),(2,0x0001,0x0080)]
    raw=packet(words,rows);n=2*len(words)+8*len(rows)
    target_words=[0x4000,0,0x0080,0,0x0080,0x3f00]
    inv=packet(target_words,[(index,after,before) for index,before,after in rows],direction=1)
    add("signed-zero-subnormal-forward",raw,n,0);add("signed-zero-subnormal-undo",inv,n,0)
    maximum_words=[0x3f00]*MAX_WORDS
    maximum_rows=[(i,0x3f00,0x3e80) for i in range(MAX_WORDS)]
    large=packet(maximum_words,maximum_rows);size=MAX_WORDS*10
    inv_large=packet([0x3e80]*MAX_WORDS,
        [(i,0x3e80,0x3f00) for i in range(MAX_WORDS)],direction=1)
    add("maximum-dense-block-forward",large,size,0)
    add("maximum-dense-block-undo",inv_large,size,0)
    add("short-header",b"",n,1)
    bad=bytearray(raw);bad[0]^=1;add("bad-magic",bytes(bad),n,2)
    bad=bytearray(raw);struct.pack_into("<Q",bad,24,len(words)+1);add("count-over-block",bytes(bad),n,3)
    add("truncated-packet",raw[:-1],n,1)
    add("short-output",raw,n-1,1)
    add("index-outside",packet(words,[(len(words),0,1)]),2*len(words)+8,3)
    add("duplicate-index",packet(words,[(0,0x3f80,0x4000)]*2),2*len(words)+16,6)
    add("descending-index",packet(words,[rows[1],rows[0]]),2*len(words)+16,6)
    add("wrong-before-word",packet(words,[(0,0x3f00,0x4000)]),2*len(words)+8,4)
    add("nonfinite-replacement",packet(words,[(0,0x3f80,0x7fc1)]),2*len(words)+8,5)
    add("noop-record",packet(words,[(0,0x3f80,0x3f80)]),2*len(words)+8,7)
    bad=bytearray(raw);struct.pack_into("<Q",bad,48,2);add("bad-direction",bytes(bad),n,2)
    add("global-block-outside",packet(words,rows,start=1,total=len(words)),n,3)
    assert len(out)==17
    return out

