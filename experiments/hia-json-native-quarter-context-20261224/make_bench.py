from pathlib import Path
import ctypes,hashlib,json,struct,sys
CORE,REF,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_json_decode_native import arena_sizes
assert hashlib.sha256(REF.read_bytes()).hexdigest()=='89216fd73c8379eb96d7ff6dc76be86f67e7a2fa7bd28afb37c5e04ce2e464c8'
R=ctypes.CDLL(str(REF.resolve())).raw_json_size;R.argtypes=[ctypes.c_void_p,ctypes.c_size_t];R.restype=ctypes.c_uint64
values={'short':{'value':1.5,'ok':True},'ascii':'Hello native assembly. '*400,'escaped':'"\\\t\r\0abc'*1000,'unicode':'灯🧪é𝄞'*800,'mixed':[{'name':'灯🧪abcd'*12,'value':1.234567890e100,'i':(1<<64)-1} for _ in range(30)],'numeric':[1.5,-0.0,5e-324,18446744073709551615,-9223372036854775808]*35,'integer':[18446744073709551615,-9223372036854775808,0]*85,'quarter':[1.5,2.25,-7.75,123.0,999999.5,0.0,-0.0]*35}
rows=[]
for name,v in values.items():
 wire=json.dumps(v,ensure_ascii=False,allow_nan=False).encode();cap,ws=arena_sizes(len(wire),4096,32);assert max(cap,ws)<=1<<20
 b=ctypes.create_string_buffer(wire);want=R(b,len(wire));assert want<0xffffffff
 reps=4000 if name=='short' else 10 if name in ('ascii','escaped','unicode') else 5
 rows.append(name.encode().ljust(16,b'\0')+struct.pack('<5Q',len(wire),cap,ws,want,reps)+wire)
OUT.write_bytes(b'HIASTRM1'+struct.pack('<Q',len(rows))+b''.join(rows));print(hashlib.sha256(OUT.read_bytes()).hexdigest())
