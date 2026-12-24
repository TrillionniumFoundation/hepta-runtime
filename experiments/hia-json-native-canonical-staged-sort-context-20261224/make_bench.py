from pathlib import Path
import ctypes,hashlib,json,struct,sys
CORE,REF,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_json_decode_native import arena_sizes
R=ctypes.CDLL(str(REF.resolve())).canonical_reference;R.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;R.restype=ctypes.c_uint32
values={'short':{'value':1.5,'ok':True},'ascii':'Hello native assembly. '*400,'escaped':'"\\\t\r\0abc'*1000,'unicode':'灯🧪é𝄞'*800,'mixed':[{'name':'灯🧪abcd'*12,'value':1.234567890e100,'i':(1<<64)-1} for _ in range(30)],'numeric':[1.5,-0.0,5e-324,18446744073709551615,-9223372036854775808]*35,'integer':[18446744073709551615,-9223372036854775808,0]*85,'quarter':[1.5,2.25,-7.75,123.0,999999.5,0.0,-0.0]*35,'sorting':{f'key{i:04}':i+0.5 for i in range(127,-1,-1)}}
values.update({'longprefix':{('shared_prefix_'*3)+f'{i:04}':i for i in range(127,-1,-1)},'longrandom':{f'{(i*11400714819323198485)%(1<<64):016x}'+'tail'*8:i for i in range(127,-1,-1)},'unicodekeys':{('灯🧪é' *5)+f'{i:04}':i for i in range(127,-1,-1)},'escapedkeys':{('a"\n\t'*8)+f'{i:04}':i for i in range(95,-1,-1)}})
rows=[]
for name,v in values.items():
 wire=json.dumps(v,ensure_ascii=False,allow_nan=False).encode();cap,ws=arena_sizes(len(wire),4096,32);sc=24*len(wire)+24;assert max(cap,ws,sc)<=1<<20
 b=ctypes.create_string_buffer(wire);out=ctypes.create_string_buffer(min(1<<20,sc));want=R(b,len(wire),out,len(out));assert want<0xffffffff
 reps=1000 if name=='short' else 5
 rows.append(name.encode().ljust(16,b'\0')+struct.pack('<6Q',len(wire),cap,ws,sc,want,reps)+wire+out.raw[:want])
OUT.write_bytes(b'HIACANON'+struct.pack('<Q',len(rows))+b''.join(rows));print(hashlib.sha256(OUT.read_bytes()).hexdigest())
