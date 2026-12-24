from pathlib import Path
import ctypes,hashlib,json,math,random,struct,sys
CORE,REF,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_json_decode_native import arena_sizes
assert hashlib.sha256(REF.read_bytes()).hexdigest()=='89216fd73c8379eb96d7ff6dc76be86f67e7a2fa7bd28afb37c5e04ce2e464c8'
R=ctypes.CDLL(str(REF.resolve())).raw_json_size;R.argtypes=[ctypes.c_void_p,ctypes.c_size_t];R.restype=ctypes.c_uint64
rng=random.Random(20261256)
def value(depth=0):
 k=rng.randrange(5 if depth>=4 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64) if rng.randrange(2) else rng.randrange(-(1<<90),1<<90)
 if k==3:
  while True:
   v=struct.unpack('<d',struct.pack('<Q',rng.getrandbits(64)))[0]
   if math.isfinite(v):return v
 if k==4:return ''.join(rng.choice(['灯','🧪','x','é','\0','\t','"','\\']) for _ in range(rng.randrange(30)))
 if k==5:return [value(depth+1) for _ in range(rng.randrange(5))]
 return {f'key{i}灯':value(depth+1) for i in range(rng.randrange(5))}
wires=[b'0',b'-0',b'1.5',b'1e4',b'1e+3',b'1E-3',b'-0.0',b'1e99999',b'1e-99999',b'{"a":[1.5,-0,1e-999],"b":"\\uD83E\\uDDEA"}',b'[18446744073709551616,-9223372036854775809,0.00001]',b' [ -0.0 , 1E+0, 0 ] ',b'["\\u0000",1.0]',b'{"nested":[1.0,1e309]}',b'[0,1.5]']
wires += [json.dumps({"integer":rng.randrange(-(1<<63),1<<64),"float":rng.choice([1.5,-0.0,5e-324,1.23456789e100]),"arr":[rng.randrange(1<<64),rng.randrange(-(1<<63),0),"灯"]},ensure_ascii=False).encode() for _ in range(100)]
wires += [json.dumps(value(),ensure_ascii=bool(i%2),indent=1 if i%3==0 else None,allow_nan=False).encode() for i in range(1000)]
wires += [json.dumps('x'*100000).encode(),json.dumps('\0'*30000).encode(),json.dumps([0]*4095).encode()]
rows=[];refuse=0;ref_calls=0
def append(wire,want=None,cap=None,ws=None,no=8,nw=4096,flag=0):
 global refuse,ref_calls
 ac,dw=arena_sizes(len(wire),4096,32);ac=ac if cap is None else cap;dw=dw if ws is None else ws
 assert max(ac,dw,no,nw,len(wire))<=1<<20
 if want is None:
  b=ctypes.create_string_buffer(wire);want=R(b,len(wire));ref_calls+=1
 refuse+=want==0xffffffff;rows.append(struct.pack('<7Q',len(wire),ac,dw,no,nw,want,flag)+wire)
wires += [json.dumps('a'*j+chr(c)+'b'*(15-j),ensure_ascii=False).encode() for j in range(16) for c in range(128)]
wires += [json.dumps('a'*j+u+'z'*16,ensure_ascii=False).encode() for j in range(16) for u in ('灯','🧪','é','𝄞')]
wires += [json.dumps({'a':[rng.randrange(-999999,999999)+rng.choice([0.0,0.25,0.5,0.75]) for _ in range(8)],'b':1.234e120}).encode() for _ in range(100)]
for wire in wires:append(wire)
invalid=[b'01',b'0.',b'1e',b'1e+',b'1.e3',b'.1',b'+1',b'--1',b'1E--2',b'[1.0,]',b'{"a":1.0,"a":2}',b'{"a":1,"\\u0061":2.1}',b'"\\ud800"',b'"\xff"',b'1.2x',b'falsex',b'1e02.1',b'',b' ',b'NaN',b'Infinity',b'[1.2 2.3]',b'['*34+b'1.0'+b']'*34,json.dumps([0]*4096).encode()]
for wire in invalid:append(wire,0xffffffff)
append(b'[1.0]',0xffffffff,no=7,flag=1);append(b'[1.0]',0xffffffff,nw=4095,flag=1);append(b'[1.0]',0xffffffff,ws=1711,flag=1);append(b'[1.0]',0xffffffff,cap=64)
OUT.write_bytes(b'HIA64RAW'+struct.pack('<Q',len(rows))+b''.join(rows));print(json.dumps({'rows':len(rows),'reference_calls':ref_calls,'refusals':refuse,'fixture_sha256':hashlib.sha256(OUT.read_bytes()).hexdigest()},sort_keys=True))
