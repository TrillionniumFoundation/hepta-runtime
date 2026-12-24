from pathlib import Path
import ctypes,hashlib,random,struct,sys,json
REF,OUT=map(Path,sys.argv[1:3]);sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(REF)=='3c7e8318c5be779d3c542427e027c0822e8278545928df9427caf1a225f29f7d'
R=ctypes.CDLL(str(REF.resolve())).typed_tree_reference;R.argtypes=[ctypes.c_void_p,ctypes.c_size_t];R.restype=ctypes.c_uint64
rng=random.Random(20261249);magic=b'HJSZ0005';rec=lambda tag,n=0,tail=b'':struct.pack('<BQ',tag,n)+tail
rows=[];refused=0
def add(packet,expected=None):
 global refused
 b=ctypes.create_string_buffer(packet);want=R(b,len(packet)) if expected is None else expected
 assert want<=0xffffffff;refused+=want==0xffffffff;rows.append(struct.pack('<QQ',len(packet),want)+packet)
for sign in (0,1):
 for exp in range(2048):
  for frac in (0,1,0xfffffffffffff):add(magic+rec(8,(sign<<63)|(exp<<52)|frac))
for _ in range(3000):add(magic+rec(8,rng.getrandbits(64)))
for _ in range(500):
 floats=[rng.getrandbits(64) for _ in range(4)]
 floats=[b&~(1<<52) if (b>>52)&2047==2047 else b for b in floats]
 text='灯🧪\0'.encode()
 add(magic+rec(7,2,rec(5,1,b'a')+rec(6,4,b''.join(rec(8,b) for b in floats))+rec(5,1,b'z')+rec(5,len(text),text)))
for packet in (b'HJSZ0004'+rec(0),magic+rec(7,1,rec(8,1)+rec(0)),magic+rec(7,2,rec(5,1,b'a')+rec(0)+rec(5,1,b'a')+rec(0)),magic+rec(7,2,rec(5,1,b'z')+rec(0)+rec(5,1,b'a')+rec(0)),magic+rec(5,1,b'\xff'),magic+rec(8,1)+rec(0),magic+rec(6,256),magic+rec(7,128),magic+b'\x08'):add(packet,0xffffffff)
OUT.write_bytes(b'HIA64F64'+struct.pack('<Q',len(rows))+b''.join(rows));print(json.dumps({'rows':len(rows),'refusals':refused,'actual_rust_reference_calls':len(rows)-9,'fixture_sha256':sha(OUT)},sort_keys=True))
