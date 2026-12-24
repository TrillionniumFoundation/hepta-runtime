from pathlib import Path
import ctypes,hashlib,json,random,struct,sys
REF,OUT=map(Path,sys.argv[1:3]);assert hashlib.sha256(REF.read_bytes()).hexdigest()=='11f5305d77812d8163fb8bfbf2d59a50e6c468d6232fb919b522bd79826b022b'
R=ctypes.CDLL(str(REF.resolve())).finite_reference;R.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_size_t];R.restype=ctypes.c_uint32
rng=random.Random(20261259)
bits=[(sign<<63)|(exp<<52)|frac for sign in (0,1) for exp in range(2048) for frac in (0,1,0xfffffffffffff)]+[rng.getrandbits(64) for _ in range(10000)]
for e in range(-323,309):
 b=struct.unpack('<Q',struct.pack('<d',float('1e'+str(e))))[0]
 bits += [(sign<<63)|(b+delta) for sign in (0,1) for delta in (-1,0,1) if 0<=b+delta<1<<63]
rows=[];refused=0
for b in bits:
 a=ctypes.create_string_buffer(b'\xa5'*32,32);want=R(b,a,24);refused+=want==0xffffffff;rows.append(struct.pack('<3Q',b,24,want)+a.raw)
for b in (0,1,0x3ff0000000000000,0x8000000000000000,0x7fefffffffffffff,0x7ff0000000000000):
 for cap in (0,1,7,23):rows.append(struct.pack('<3Q',b,cap,0xffffffff)+b'\xa5'*32);refused+=1
OUT.write_bytes(b'HIA64FMT'+struct.pack('<Q',len(rows))+b''.join(rows));print(json.dumps({'rows':len(rows),'actual_rust_reference_calls':len(bits),'refusals':refused,'sha256':hashlib.sha256(OUT.read_bytes()).hexdigest()},sort_keys=True))
