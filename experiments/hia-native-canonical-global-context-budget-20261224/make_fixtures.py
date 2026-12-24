from pathlib import Path
import ctypes,hashlib,json,struct,sys,random
CORE,REF,OUT=map(Path,sys.argv[1:4]);seed=int(sys.argv[4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_json_decode_native import arena_sizes
assert hashlib.sha256(REF.read_bytes()).hexdigest()=='0e7df3fdde799ccca7f5916d7bd66dd2f16e0f41c1e0dfd9117fc3a0ff9d4057'
R=ctypes.CDLL(str(REF.resolve())).canonical_reference;R.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;R.restype=ctypes.c_uint32
rng=random.Random(seed);q=1+seed%3
values={
 'short':{'r':rng.randrange(-50,50)+.25,'ok':True},
 'ascii':''.join(rng.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -:') for _ in range(1800+500*q)),
 'escaped':('a"\\\t\x00\nZ')*(175+25*q),
 'unicode':('中文é🧪Ω')*(180+30*q),
 'mixed':[{'project':'甲🧪native'*3,'real':rng.random()*1e100,'id':rng.randrange(1<<64)} for _ in range(6+2*q)],
 'numeric':[rng.choice([1.25,5e-324,1.2345e45,18446744073709551615,-9223372036854775808]) for _ in range(27+5*q)],
 'integer':[rng.randrange(-(1<<63),1<<64) for _ in range(80+15*q)],
 'quarter':[rng.randrange(-500000,500000)+rng.choice([0,.25,.5,.75]) for _ in range(55+10*q)],
 'sorting':{f'z{i:04}':rng.randrange(-100,100)+.25 for i in rng.sample(range(256),40+10*q)},
 'longprefix':{('shared_prefix_'*(2+q))+f'{i:04}':i for i in rng.sample(range(256),40+10*q)},
 'longrandom':{f'{rng.getrandbits(64):016x}'+'tail'*q:i for i in range(40+10*q)},
 'unicodekeys':{('灯🧪é'*(2+q))+f'{i:04}':i for i in rng.sample(range(256),40+10*q)},
 'escapedkeys':{('a"\n\t'*(3+q))+f'{i:04}':i for i in rng.sample(range(256),30+10*q)}}
rows=[]
for name,v in values.items():
 wire=json.dumps(v,ensure_ascii=False,allow_nan=False,sort_keys=False).encode();ac,ws=arena_sizes(len(wire),4096,32);sc=24*len(wire)+24;assert max(ac,ws,sc)<=1<<20
 b=ctypes.create_string_buffer(wire);out=ctypes.create_string_buffer(sc);want=R(b,len(wire),out,len(out));assert want<0xffffffff
 reps=250 if name=='short' else 3
 rows.append(name.encode().ljust(16,b'\0')+struct.pack('<6Q',len(wire),ac,ws,sc,want,reps)+wire+out.raw[:want])
OUT.write_bytes(b'HIAGLOB1'+struct.pack('<Q',len(rows))+b''.join(rows));print(json.dumps({'seed':seed,'rows':len(rows),'reference_calls':len(rows),'fixture_sha256':hashlib.sha256(OUT.read_bytes()).hexdigest()}))
