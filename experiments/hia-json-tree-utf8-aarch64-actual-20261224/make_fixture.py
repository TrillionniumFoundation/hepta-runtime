from pathlib import Path
import ctypes,hashlib,json,random,struct,sys
REF,OUT=map(Path,sys.argv[1:3]);sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(REF)=='111f346d0c61661fac942ff8c11a47beb7b837a3295976ca72c3325d191de681'
lib=ctypes.CDLL(str(REF.resolve()));tree=lib.tree_reference;utf=lib.utf8_reference
for f in (tree,utf):f.argtypes=[ctypes.c_void_p,ctypes.c_size_t];f.restype=ctypes.c_uint64
rng=random.Random(20261239);alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞']
def rand(depth=0):
 k=rng.randrange(5 if depth>=4 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64)
 if k==3:return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,30)))
 if k==4:return rng.choice([-1,0,1,9,10,-(1<<63),(1<<64)-1])
 if k==5:return [rand(depth+1) for _ in range(rng.randrange(0,5))]
 return {f'k{i} 灯\0':rand(depth+1) for i in range(rng.randrange(0,5))}
def record(tag,payload=0,extra=b''):return struct.pack('<BQ',tag,payload)+extra
def pack(v):
 if v is None:return record(0)
 if v is False:return record(1)
 if v is True:return record(2)
 if isinstance(v,int):return record(3 if v>=0 else 4,v&((1<<64)-1))
 if isinstance(v,str):
  data=v.encode();return record(5,len(data),data)
 if isinstance(v,list):return record(6,len(v),b''.join(map(pack,v)))
 if isinstance(v,dict):return record(7,len(v),b''.join(pack(k)+pack(x) for k,x in v.items()))
 raise ValueError(v)
magic=b'HJSZ0002';rows=[]
def append(packet,result):
 assert len(packet)<=1<<20 and result<=0xffffffff;rows.append(struct.pack('<QQ',len(packet),result)+packet)
values=[None,False,True,0,-(1<<63),(1<<64)-1,{},[],{'灯':[1,None,'🧪']},'\0'*((1<<20)-17)]
values += [rand() for _ in range(512-len(values))]
for v in values:
 text=json.dumps(v,ensure_ascii=False,separators=(',',':')).encode();buf=ctypes.create_string_buffer(text)
 want=tree(buf,len(text));assert want==len(text);append(magic+pack(v),want)
data_cases=[bytes([c]) for c in range(256)]+[bytes(rng.getrandbits(8) for _ in range(rng.randrange(2,8))) for _ in range(256)]
data_cases+=[b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xe0\x9f\x80',b'\xf0\x80\x80\x80',b'\xe2\x82',b'\xc0\x80',b'x'*((1<<20)-18)+b'\xff']
for data in data_cases:
 buf=ctypes.create_string_buffer(data);want=utf(buf,len(data));append(magic+record(5,len(data),data),want)
for bad in [b'HJSZ',b'NOPE0002'+record(0),magic+record(8),magic+record(0,1),magic+record(1,1),magic+b'\0',magic+record(5,4,b'x'),magic+record(6,256),magic+record(7,128),magic+record(6,2,record(0)),magic+record(0)+record(0),magic+record(7,1,record(3,1)+record(0)),magic+record(7,1,pack('k')),magic+record(7,1,record(5,1,b'\xff')+record(0))]:
 append(bad,0xffffffff)
OUT.write_bytes(b'HIA64JSN'+struct.pack('<Q',len(rows))+b''.join(rows));print(len(rows),OUT.stat().st_size,sha(OUT))
