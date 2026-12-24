from pathlib import Path
import ctypes,hashlib,json,struct,sys,random
CORE,REF,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_json_decode_native import arena_sizes
assert hashlib.sha256(REF.read_bytes()).hexdigest()=='0e7df3fdde799ccca7f5916d7bd66dd2f16e0f41c1e0dfd9117fc3a0ff9d4057'
R=ctypes.CDLL(str(REF.resolve())).canonical_reference;R.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;R.restype=ctypes.c_uint32
rng=random.Random(202612241707)
values={}
for variant in (0,1):
 suffix=str(variant)
 values.update({
 'short'+suffix:{'result':-0.5 if variant else 3.75,'valid':False},
 'ascii'+suffix:''.join(rng.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -:') for _ in range(3200+variant*1800)),
 'escaped'+suffix:('a"\\\t\x00\nZ' if variant else '\x01\x0b\\\r\fQ')*(260+variant*120),
 'unicode'+suffix:('中文é🧪Ω' if variant else 'λπ🦀文Ü')*(250+variant*130),
 'mixed'+suffix:[{'project':'甲🧪native'*3,'real':rng.random()*1e100,'id':rng.randrange(1<<64)} for _ in range(8+variant*6)],
 'numeric'+suffix:[rng.choice([1.25,5e-324,1.2345e45,18446744073709551615,-9223372036854775808]) for _ in range(45+variant*30)],
 'integer'+suffix:[rng.randrange(-(1<<63),1<<64) for _ in range(120+80*variant)],
 'quarter'+suffix:[rng.randrange(-500000,500000)+rng.choice([0,.25,.5,.75]) for _ in range(95+variant*45)],
 'sorting'+suffix:{f'z{i:04}':rng.randrange(-100,100)+.25 for i in rng.sample(range(256),60+variant*40)}})
rows=[]
for name,v in values.items():
 wire=json.dumps(v,ensure_ascii=False,allow_nan=False,sort_keys=False).encode();cap,ws=arena_sizes(len(wire),4096,32);sc=24*len(wire)+24;assert max(cap,ws,sc)<=1<<20
 b=ctypes.create_string_buffer(wire);out=ctypes.create_string_buffer(min(1<<20,sc));want=R(b,len(wire),out,len(out));assert want<0xffffffff
 reps=400 if name.startswith('short') else 3
 rows.append(name.encode().ljust(16,b'\0')+struct.pack('<6Q',len(wire),cap,ws,sc,want,reps)+wire+out.raw[:want])
OUT.write_bytes(b'HIACONTX'+struct.pack('<Q',len(rows))+b''.join(rows));print(json.dumps({'sha256':hashlib.sha256(OUT.read_bytes()).hexdigest(),'rows':len(rows),'actual_Rust_writer_calls':len(rows)}))
