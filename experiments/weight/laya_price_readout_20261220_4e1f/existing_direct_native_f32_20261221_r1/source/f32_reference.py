"""Pure integer/byte reference for F32 literal scatter and inverse packets."""
import struct
MAGIC=int.from_bytes(b"HF32SC01","little")
HEADER=128
MAX_WORDS=32768
MAX_MODEL_WORDS=1<<31
def packet(words,records,*,start=0,total=None,direction=0):
 n=len(words)
 if total is None:total=n
 h=struct.pack("<8Q",MAGIC,1,n,len(records),start,total,direction,0)+bytes.fromhex("11"*32)+bytes.fromhex("22"*32)
 return h+b"".join(struct.pack("<QII",*r) for r in records)+struct.pack("<"+"I"*n,*words)
def evaluate(raw,initial_output):
 unchanged=bytes(initial_output)
 if len(raw)<HEADER:return 1,unchanged
 magic,version,n,k,start,total,direction,reserved=struct.unpack("<8Q",raw[:64])
 if magic!=MAGIC or version!=1 or direction>1 or reserved:return 2,unchanged
 if not(1<=n<=MAX_WORDS and 1<=k<=n and 1<=total<=MAX_MODEL_WORDS and start<=total and start+n<=total):return 3,unchanged
 at=HEADER+16*k
 if len(raw)!=at+4*n or len(unchanged)!=4*n+16*k:return 1,unchanged
 rows=[struct.unpack_from("<QII",raw,HEADER+16*i) for i in range(k)]
 previous=None
 for index,before,after in rows:
  if index>=n:return 3,unchanged
  if previous is not None and index<=previous:return 6,unchanged
  previous=index
  if before==after:return 7,unchanged
  if before&0x7f800000==0x7f800000 or after&0x7f800000==0x7f800000:return 5,unchanged
  if struct.unpack_from("<I",raw,at+4*index)[0]!=before:return 4,unchanged
 target=bytearray(raw[at:])
 for index,before,after in rows:struct.pack_into("<I",target,4*index,after)
 undo=b"".join(struct.pack("<QII",index,after,before) for index,before,after in rows)
 return 0,bytes(target)+undo
def inverse_packet(raw,output):
 h=list(struct.unpack("<8Q",raw[:64]));n,k=h[2],h[3];h[6]=1-h[6]
 assert len(output)==4*n+16*k
 return struct.pack("<8Q",*h)+raw[64:128]+output[4*n:]+output[:4*n]
def cases():
 out=[]
 def add(name,p,size,status):out.append({"name":name,"packet":p,"output":bytes([0xa5])*size,"expected_status":status})
 words=[0x3f800000,0x80000000,0x00000001,0,0x00800000,0x7f7fffff]
 rows=[(0,0x3f800000,0x40000000),(1,0x80000000,0),(2,0x00000001,0x00800000),(5,0x7f7fffff,0xff7fffff)]
 raw=packet(words,rows);size=4*len(words)+16*len(rows)
 target=[0x40000000,0,0x00800000,0,0x00800000,0xff7fffff]
 add("signed-zero-subnormal-maxfinite-forward",raw,size,0)
 add("signed-zero-subnormal-maxfinite-undo",packet(target,[(i,a,b) for i,b,a in rows],direction=1),size,0)
 large=packet([0x3f000000]*MAX_WORDS,[(i,0x3f000000,0x3e800000) for i in range(MAX_WORDS)])
 add("maximum-dense-block-forward",large,20*MAX_WORDS,0)
 large_inv=packet([0x3e800000]*MAX_WORDS,[(i,0x3e800000,0x3f000000) for i in range(MAX_WORDS)],direction=1)
 add("maximum-dense-block-undo",large_inv,20*MAX_WORDS,0)
 add("short-header",b"",size,1)
 def corrupt(name,offset,value,status):
  b=bytearray(raw);struct.pack_into("<Q",b,offset,value);add(name,bytes(b),size,status)
 corrupt("bad-magic",0,0,2);corrupt("bad-version",8,2,2);corrupt("bad-direction",48,2,2);corrupt("nonzero-reserved",56,1,2)
 corrupt("zero-words",16,0,3);corrupt("oversize-block",16,MAX_WORDS+1,3)
 corrupt("zero-count",24,0,3);corrupt("count-over-block",24,len(words)+1,3)
 add("truncated-packet",raw[:-1],size,1);add("short-output",raw,size-1,1)
 add("index-outside",packet(words,[(len(words),0,1)]),4*len(words)+16,3)
 add("duplicate-index",packet(words,[(0,0x3f800000,0x40000000)]*2),4*len(words)+32,6)
 add("descending-index",packet(words,[rows[1],rows[0]]),4*len(words)+32,6)
 add("wrong-before-word",packet(words,[(0,0x3f000000,0x40000000)]),4*len(words)+16,4)
 add("nan-replacement",packet(words,[(0,0x3f800000,0x7fc00001)]),4*len(words)+16,5)
 add("infinite-replacement",packet(words,[(0,0x3f800000,0xff800000)]),4*len(words)+16,5)
 add("infinite-source",packet([0x7f800000],[(0,0x7f800000,0)]),20,5)
 add("noop-record",packet(words,[(0,0x3f800000,0x3f800000)]),4*len(words)+16,7)
 add("global-block-outside",packet(words,rows,start=1,total=len(words)),size,3)
 add("max-global-start",packet(words,rows,start=(1<<64)-1,total=len(words)),size,3)
 # The low half is a BF16 NaN pattern, but the whole F32 word is finite.
 add("finite-f32-with-bf16-nan-low-half",packet([0x3f807fc1],[(0,0x3f807fc1,0x4000ffff)]),20,0)
 add("index-high32-nonzero",packet(words,[(1<<32,0,1)]),4*len(words)+16,3)
 assert len(out)==27
 return out
