from pathlib import Path
import ctypes,hashlib,json,math,random,struct,sys
CORE,REF,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_json_decode_native import arena_sizes
assert hashlib.sha256(REF.read_bytes()).hexdigest()=='0e7df3fdde799ccca7f5916d7bd66dd2f16e0f41c1e0dfd9117fc3a0ff9d4057'
R=ctypes.CDLL(str(REF.resolve())).canonical_reference;R.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];R.restype=ctypes.c_uint32
rng=random.Random(20261261)
def value(depth=0):
 k=rng.randrange(5 if depth>=4 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64) if rng.randrange(2) else rng.randrange(-(1<<90),1<<90)
 if k==3:
  while True:
   v=struct.unpack('<d',struct.pack('<Q',rng.getrandbits(64)))[0]
   if math.isfinite(v):return v
 if k==4:return ''.join(rng.choice(['灯','🧪','x','é','\0','\t','"','\\','\u2028','\u2029']) for _ in range(rng.randrange(30)))
 if k==5:return [value(depth+1) for _ in range(rng.randrange(5))]
 keys=[f'key{i}灯' for i in range(rng.randrange(5))];rng.shuffle(keys);return {key:value(depth+1) for key in keys}
wires=[b'0',b'-0',b'1.5',b'1e4',b'1e+3',b'1E-3',b'-0.0',b'1e99999',b'1e-99999',b'{"z":[1.5,-0,1e-999],"a":"\\uD83E\\uDDEA"}',b'[18446744073709551616,-9223372036854775809,0.00001]',b' [ -0.0 , 1E+0, 0 ] ',b'["\\u0000",1.0]',b'{"nested":[1.0,1e309]}']
wires += [json.dumps({"Z":rng.randrange(-(1<<63),1<<64),"a":rng.choice([1.5,-0.0,5e-324,1.23456789e100]),"arr":[rng.randrange(1<<64),rng.randrange(-(1<<63),0),"灯"]},ensure_ascii=False).encode() for _ in range(100)]
wires += [json.dumps(value(),ensure_ascii=bool(i%2),indent=1 if i%3==0 else None,allow_nan=False).encode() for i in range(1000)]
wires += [b'[1.00,1.5,1.25,1.75,-1.50,0.00,-0.0]',b'{"z":1.50,"a":-0.00,"b":999999.75}']
wires += [json.dumps({f'key{i:04}灯':i+0.5 for i in range(127,-1,-1)},ensure_ascii=False).encode(),json.dumps({f'{i:04}':i for i in range(511,-1,-1)}).encode(),json.dumps('x'*100000).encode(),json.dumps('\0'*30000).encode()]
for lane in range(8):
 for byte in (0,1,8,9,10,13,31,32,33,34,35,91,92,93,126,127):
  wires.append(json.dumps("a"*lane+chr(byte)+"b"*(15-lane),ensure_ascii=False).encode())
 for char in ("é","灯","🧪"):
  wires.append(json.dumps("a"*lane+char+"b"*(15-lane),ensure_ascii=False).encode())
wires += [json.dumps("a"*n).encode() for n in range(33)]
for prefix in ('abcdefgh','ABCDEFGHabcdefgh','灯🧪éabcdefgh','0123456789'*4):
 for variant in range(8):
  keys=[prefix+''.join(rng.choice('AaBbCc123你🧪é') for _ in range(i%13))+f'{i:04}' for i in range(30+variant)]
  rng.shuffle(keys);wires.append(json.dumps({k:i for i,k in enumerate(keys)},ensure_ascii=bool(variant%2)).encode())
rows=[];refused=ref_calls=0
def add(wire,want=None,cap=None,nocap=24,sc=None):
 global refused,ref_calls
 ac,dw=arena_sizes(len(wire),4096,32)
 if want is None:
  b=ctypes.create_string_buffer(wire);maxcap=min(1<<20,8*len(wire)+128);o=ctypes.create_string_buffer(maxcap)
  want=R(b,len(wire),o,maxcap);ref_calls+=1;cap=want if want!=0xffffffff else maxcap
  output=o.raw[:want] if want!=0xffffffff else b''
 else:assert want==0xffffffff and cap is not None;output=b''
 assert max(ac,dw,cap,nocap,len(wire))<=1<<20
 required=24*len(wire)+24
 if sc is None:sc=min(1<<20,required)
 if required>1<<20:want=0xffffffff;output=b''
 refused+=want==0xffffffff;rows.append(struct.pack('<8Q',len(wire),cap,ac,dw,nocap,want,len(output),sc)+wire+output)
for wire in wires:add(wire)
invalid=[b'01',b'0.',b'1e',b'1e+',b'1.e3',b'.1',b'+1',b'--1',b'1E--2',b'[1.0,]',b'{"a":1.0,"a":2}',b'{"a":1,"\\u0061":2.1}',b'"\\ud800"',b'"\xff"',b'1.2x',b'falsex',b'1e02.1',b'',b' ',b'NaN',b'Infinity',b'[1.2 2.3]',b'['*34+b'1.0'+b']'*34,json.dumps([0]*4096).encode()]
for w in invalid:add(w,0xffffffff,128)
add(b'[0,1.5]',0xffffffff,6);add(b'[0,1.5]',0xffffffff,7,23);add(b'[0,1.5]',0xffffffff,0)
add(b'[0,1.5]',0xffffffff,7,sc=24*len(b'[0,1.5]')+23)
OUT.write_bytes(b'HIA64STG'+struct.pack('<Q',len(rows))+b''.join(rows));print(json.dumps({'rows':len(rows),'actual_rust_reference_calls':ref_calls,'refusals':refused,'fixture_sha256':hashlib.sha256(OUT.read_bytes()).hexdigest()}))
