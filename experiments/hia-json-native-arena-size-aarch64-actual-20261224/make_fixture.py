from pathlib import Path
import ctypes,sys,hashlib,json,random,struct
root,dec,ref,out=map(Path,sys.argv[1:5]);sys.path.insert(0,str(root.resolve()))
from hepta.hia_json_decode_native import arena_sizes,materialize
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(dec)=='cdc327248b809b709ef4be709f42ef9feeefef6ae59255620b136932543aa276'
assert sha(ref)=='111f346d0c61661fac942ff8c11a47beb7b837a3295976ca72c3325d191de681'
D=ctypes.CDLL(str(dec.resolve())).f0;D.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;D.restype=ctypes.c_uint64
R=ctypes.CDLL(str(ref.resolve())).tree_reference;R.argtypes=[ctypes.c_void_p,ctypes.c_size_t];R.restype=ctypes.c_uint64
rng=random.Random(20261244);alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞','\u2028']
def rand(depth=0):
 k=rng.randrange(4 if depth>=4 else 6)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64)
 if k==3:return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(25)))
 if k==4:return [rand(depth+1) for _ in range(rng.randrange(4))]
 return {f'k{i} 灯\0':rand(depth+1) for i in range(rng.randrange(4))}
wires=[b'-0',b'0',b'18446744073709551615',b'-9223372036854775808',b' [ -0, 0, 1, null, false, true ] ',b'{"a":"\\u0000","b":"\\ud83e\\uddea"}']
values=[None,False,True,0,1,-1,-(1<<63),(1<<64)-1,'',{},[],{'x':['灯','é','\n',None]},[0]*255,'\0'*30000]
values += [rand() for _ in range(512-len(wires)-len(values))]
for i,v in enumerate(values):wires.append(json.dumps(v,ensure_ascii=bool(i%2),indent=1 if i%3==0 else None).encode())
numeric=[b'18446744073709551616',b'-9223372036854775809',b'[0, 999999999999999999999999999999]']
negative=[b'{"a":1,"a":2}',b'{"a":1,"\\u0061":2}',b'1.5',b'1e4',b'[1,]',b'"\\ud800"',b'"\xff"',b'01']
rows=[]
for w in wires+numeric+negative:
 size,ws=arena_sizes(len(w),4096,32);assert size<=1<<20 and ws<=1<<20
 inp=ctypes.create_string_buffer(w);arena=ctypes.create_string_buffer(size);work=ctypes.create_string_buffer(ws)
 struct.pack_into('<QQ',work,48,4096,32)
 result=D(inp,len(w),arena,size,work,ws);assert inp.raw[:-1]==w
 if w in negative:assert result in (0xffffffff,0xfffffffc);data=b'';want=0
 else:
  data=arena.raw[:result];assert 64<=result<=size;materialize(data,w)
  want=0xffffffff if w in numeric else R(inp,len(w))
  assert want<=0xffffffff
 rows.append(struct.pack('<6Q',len(w),size,ws,result,len(data),want)+w+data)
out.write_bytes(b'HIA64ARN'+struct.pack('<Q',len(rows))+b''.join(rows))
print(json.dumps({'rows':len(rows),'actual_x64_decoder_calls':len(rows),'original_independent_materializations':len(wires)+len(numeric),'actual_rust_writer_calls':len(wires),'source_refusals':len(negative),'numeric_refusals':len(numeric),'sha256':sha(out)},sort_keys=True))
