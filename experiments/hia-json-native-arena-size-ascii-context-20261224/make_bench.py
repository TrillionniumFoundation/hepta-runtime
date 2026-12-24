from pathlib import Path
import sys,ctypes,json,struct,hashlib
ROOT,DEC,REF,OUT=map(Path,sys.argv[1:5]);sys.path.insert(0,str(ROOT.resolve()))
from hepta.hia_json_decode_native import arena_sizes,materialize
D=ctypes.CDLL(str(DEC.resolve())).f0;D.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;D.restype=ctypes.c_uint64
R=ctypes.CDLL(str(REF.resolve())).tree_reference;R.argtypes=[ctypes.c_void_p,ctypes.c_size_t];R.restype=ctypes.c_uint64
values={'short':'Hello, HIA','ascii':'Hello native assembly. '*1200,'escaped':'"\\\t\r\0abc'*3000,'unicode':'灯🧪é𝄞'*2300,'mixed':('hello, world '+ '灯🧪'+ '\n')*1200,'numeric':[18446744073709551615,-9223372036854775808,0]*85}
rows=[]
for name,v in values.items():
 wire=json.dumps(v,ensure_ascii=False).encode();cap,ws=arena_sizes(len(wire),4096,32);assert cap<=1<<20 and ws<=1<<20
 b=ctypes.create_string_buffer(wire);a=ctypes.create_string_buffer(cap);w=ctypes.create_string_buffer(ws);struct.pack_into('<QQ',w,48,4096,32)
 status=D(b,len(wire),a,cap,w,ws);assert 64<=status<=cap;arena=a.raw[:status];materialize(arena,wire)
 want=R(b,len(wire));reps=20000 if name=='short' else 150 if name=='numeric' else 30
 rows.append(name.encode().ljust(16,b'\0')+struct.pack('<4Q',len(wire),len(arena),want,reps)+wire+arena)
OUT.write_bytes(b'HIABENCH'+struct.pack('<Q',len(rows))+b''.join(rows));print(hashlib.sha256(OUT.read_bytes()).hexdigest())
