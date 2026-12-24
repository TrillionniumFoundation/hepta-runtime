"""Generate independent source-oracle fixtures from exact retained libraries."""
from pathlib import Path
import ctypes,hashlib,random,struct,sys
DISPLAY,INDEX,WINDOW,OUT=map(Path,sys.argv[1:5])
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(DISPLAY)=='bbb2330f6b63d0327634665187c0557fd3f46d93ecee100c5f4de0c074908b76'
assert sha(INDEX)=='d570ee7d9bc46226881369c583641d88a0e9f07f809243291d6747eecb23434d'
assert sha(WINDOW)=='2c4d9dd3dc5fed66eed368b95abb6693126aabf00cf77e340ff4e181f3d415d0'
D=ctypes.CDLL(str(DISPLAY.resolve()));I=ctypes.CDLL(str(INDEX.resolve()));W=ctypes.CDLL(str(WINDOW.resolve()))
U=ctypes.c_uint64;S=ctypes.c_int64;P=ctypes.c_void_p
render=D.display_reference;render.argtypes=[U,P,ctypes.c_size_t,P,ctypes.c_size_t];render.restype=ctypes.c_size_t
for k in ('strict','clamped'):
 q=getattr(I,k+'_reference');q.argtypes=[S,U,ctypes.POINTER(U)];q.restype=ctypes.c_uint32
names=['range_first','range_last','range_status','range_marker','smart_status','smart_head','smart_tail','smart_hidden']
for n in names:
 f=getattr(W,n);f.argtypes=[U,U,S] if n.startswith('range') else [U,U];f.restype=U
rng=random.Random(20261234);alphabet=['a','灯','é','🧪','\x00','\r','\n','|']
rows=[];mask=(1<<64)-1
for j in range(512):
 index=[0,1,9,10,99,100,mask][j] if j<7 else rng.getrandbits(64)
 data=''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,28))).encode()
 assert len(data)<=128
 src=ctypes.create_string_buffer(data);out=ctypes.create_string_buffer(len(data)+24)
 n=render(index,src,len(data),out,len(out));expected=out.raw[:n];prefix=expected.split(b'|',1)[0]
 h=int(prefix.rsplit(b':',1)[1],16)
 signed=[-(1<<63),-1,0,1,(1<<63)-1][j] if j<5 else rng.randrange(-(1<<63),1<<63)
 total=[0,1,mask,1<<63][j] if j<4 else rng.getrandbits(64)
 nums=[]
 for k in ('strict','clamped'):
  value=U();status=getattr(I,k+'_reference')(signed,total,ctypes.byref(value));nums.extend([status,value.value])
 start=0 if j<5 else rng.getrandbits(64);end=[-3,-2,-1,0,1][j] if j<5 else rng.randrange(-(1<<63),1<<63)
 maximum=0 if j<5 else rng.getrandbits(64)
 vals=[getattr(W,k)(total,start,end) if k.startswith('range') else getattr(W,k)(total,maximum) for k in names]
 words=[index,len(data),len(expected),len(prefix),h,signed&mask,total]+nums+[start,end&mask,maximum]+vals
 assert len(words)==22
 rows.append(struct.pack('<22Q',*words)+data+expected+prefix)
OUT.write_bytes(b'HIA64DSP'+struct.pack('<Q',len(rows))+b''.join(rows));print(sha(OUT),len(rows),OUT.stat().st_size)
