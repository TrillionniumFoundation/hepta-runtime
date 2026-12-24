from pathlib import Path
import ctypes,hashlib,json,random,sys
CORE,DIR,ORIG,OUT=map(Path,sys.argv[1:5]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
o=ctypes.CDLL(str(ORIG.resolve())).json_number_kind;o.argtypes=[ctypes.c_void_p,ctypes.c_uint64];o.restype=ctypes.c_uint32
n=ctypes.CDLL(str((DIR/'kind.so').resolve())).json_number_kind_span;n.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64];n.restype=ctypes.c_uint32
rng=random.Random(20261253)
tokens=[bytes([i]) for i in range(256)]+[bytes([i,j]) for i in range(256) for j in range(256)]
tokens += [str(rng.randrange(-(1<<80),1<<80)).encode() for _ in range(4000)]
tokens += [('%de%+d'%(rng.randrange(-100000,100000),rng.randrange(-350,350))).encode() for _ in range(4000)]
tokens += [b'0',b'-0',b'1.5',b'1e+',b'01',b'',b'18446744073709551616',b'-9223372036854775808']
refused=0
for t in tokens:
 pre=bytes(rng.getrandbits(8) for _ in range(rng.randrange(12)));post=bytes(rng.getrandbits(8) for _ in range(rng.randrange(12)));raw=pre+t+post
 a=ctypes.create_string_buffer(t);b=ctypes.create_string_buffer(raw);before=(a.raw,b.raw)
 expected=o(a,len(t));got=n(b,len(raw),len(pre),len(t));assert got==expected and before==(a.raw,b.raw),(t,expected,got)
 refused+=got==0xffffffff
raw=b'abc';b=ctypes.create_string_buffer(raw)
for start,length in [(4,1),(3,1),(1,3),((1<<64)-1,1),(1,(1<<64)-1)]:
 assert n(b,len(raw),start,length)==0xffffffff
p=assemble_program((DIR/'json_number_kind_span.hepta').read_bytes())
orig=assemble_program((ORIG.parent/'json_number_kind.hepta').read_bytes())
a=p.as_dict()['functions'][0];q=orig.as_dict()['functions'][0];ab={b['id']:b for b in a['blocks']};qb={b['id']:b for b in q['blocks']}
assert set(ab)-set(qb)=={'span_range','span_enter'} and all(ab[k]==v for k,v in qb.items() if k not in ('entry','first'))
report={'core_sha256':p.sha256,'original_core_sha256':orig.sha256,'source_sha256':sha(DIR/'json_number_kind_span.hepta'),'actual_original_and_span_comparisons':len(tokens),'span_refusals':refused,'actual_out_of_extent_refusals':5,'scope':'explicit raw offset/length lexeme classification; unchanged original DFA except span entry and sign index, no owner/production'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
