"""Bounded read-only native HIA string size vs exact Runtime serde JSON writer."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,re,subprocess,sys,tarfile
CORE,RUNTIME,SOURCE,RUSTC,DEPS,CRATE,OUT=map(Path,sys.argv[1:8]);CORE=CORE.resolve();RUNTIME=RUNTIME.resolve();RUSTC=RUSTC.resolve();DEPS=DEPS.resolve();OUT.mkdir(exist_ok=False)
sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
locked='c841b55ecdae098c80dcae9cf767f6f8a0c2cdb3416bbef72181df4d0fe73f14'
assert sha(CRATE.read_bytes())==locked
assert ('name = "serde_json"\nversion = "1.0.151"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "'+locked+'"') in (RUNTIME/'Cargo.lock').read_text()
with tarfile.open(CRATE) as tf:serde_source=tf.extractfile('serde_json-1.0.151/src/ser.rs').read()
table_raw=re.search(rb'static ESCAPE: \[u8; 256\] = \[(.*?)\];',serde_source,re.S).group(1)
tokens=re.findall(r'\b(?:UU|BB|TT|NN|FF|RR|QU|BS|__)\b',re.sub(r'//[^\n]*','',table_raw.decode()))
assert len(tokens)==256
table=[1 if t=='__' else 6 if t=='UU' else 2 for t in tokens]
p=assemble_program(SOURCE.read_bytes());doc=p.as_dict();fs={f['name']:f for f in doc['functions']}
helper=fs['encoded_byte_size'];assert len(helper['blocks'])==1
byte=z3.BitVec('byte',8);env={'byte':byte}
for o in helper['blocks'][0]['ops']:
 k=o['op'];out=o['out'][0];a=[env[n] for n in o['args']]
 if k=='const':v=z3.BitVecVal(o['attrs']['value'],8 if out['type']=='u8' else 32)
 elif k=='compare.eq':v=a[0]==a[1]
 elif k=='compare.lt':v=z3.ULT(*a)
 elif k=='bool.or':v=z3.Or(*a)
 elif k=='select':v=z3.If(*a)
 else:raise ValueError(k)
 env[out['name']]=v
actual=env[helper['blocks'][0]['term']['values'][0]]
oracle=z3.BitVecVal(1,32)
for i,cost in enumerate(table):oracle=z3.If(byte==z3.BitVecVal(i,8),z3.BitVecVal(cost,32),oracle)
proof=[]
def prove(name,c):
 s=z3.Solver();s.add(c);assert s.check()==z3.unsat,name;proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
prove('all_u8_exact_original_serde_escape_table',actual!=oracle)
blocks={b['id']:b for b in fs['json_string_size']['blocks']}
assert [o['op'] for o in blocks['body']['ops']]==['buffer.load','call','int.add.wrap','const','int.add.wrap']
assert blocks['body']['ops'][1]['attrs']=={'function':'encoded_byte_size'}
assert blocks['loop']['ops'][0]['op']=='compare.lt' and blocks['loop']['ops'][0]['args']==['i','n']
assert blocks['body']['term']['target']=='loop'
n,i,total,cost=z3.Ints('n i total cost')
domain=z3.And(n>=0,n<=1<<20,i>=0,i<=n,total>=2+i,total<=2+6*i)
more=i<n;c=z3.And(cost>=1,cost<=6)
prove('read_index_has_extent',z3.And(domain,more,z3.Or(i<0,i>=n)))
prove('size_counter_no_u32_wrap',z3.And(domain,more,c,total+cost>=1<<32))
prove('loop_preserves_lower_bound',z3.And(domain,more,c,total+cost<2+i+1))
prove('loop_preserves_upper_bound',z3.And(domain,more,c,total+cost>2+6*(i+1)))
prove('loop_progress_and_extent',z3.And(domain,more,z3.Or(i+1<=i,i+1>n)))
prove('exit_exact_input_length',z3.And(domain,z3.Not(more),i!=n))
commit='85b924cbff58002735a45a6c1c91338e5e89731f';path='src/utils/json_size.rs'
raw=subprocess.check_output(['git','-C',str(RUNTIME),'show',commit+':'+path]);assert raw==(RUNTIME/path).read_bytes()
rs=OUT/'reference.rs';rs.write_bytes(raw+b'''
#[no_mangle]
pub unsafe extern "C" fn json_string_reference(data:*const u8,n:usize)->usize {
 let s=std::str::from_utf8(std::slice::from_raw_parts(data,n)).unwrap();
 serialized_json_size(s).unwrap()
}
''')
serde=DEPS/'libserde-118c52b665721634.rlib';serde_json=DEPS/'libserde_json-8849f628d43092a6.rlib'
rust_so=OUT/'ref.so'
subprocess.run([str(RUSTC),'--crate-type','cdylib','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(DEPS),'--extern','serde='+str(serde),'--extern','serde_json='+str(serde_json),str(rs),'-o',str(rust_so)],check=True)
im=emit_program_machine(p,foreign_buffer_exports=(('json_string_size',1<<20),))
obj=OUT/'size.o';obj.write_bytes(im.object_bytes);so=OUT/'size.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
rng=random.Random(20261235)
cases=[b'',bytes(range(128)),b'\0'*(1<<20),b'x'*(1<<20),('灯🧪'*149796).encode()]
cases += [chr(i).encode() for i in range(256)]
alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞','\u2028','\u2029','𐐷','\uffff']
cases += [''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,256))).encode() for _ in range(5000)]
with ExitStack() as stack:
 def load(raw):
  fd,_=_sealed_executable(raw);stack.callback(os.close,fd);assert os.pread(fd,len(raw)+1,0)==raw
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle);return fd,lib
 fd,hia=load(so.read_bytes());rf,rust=load(rust_so.read_bytes())
 native=hia.json_string_size;native.argtypes=[ctypes.c_void_p,ctypes.c_uint64];native.restype=ctypes.c_uint64
 helper=hia.encoded_byte_size;helper.argtypes=[ctypes.c_uint8];helper.restype=ctypes.c_uint32
 ref=rust.json_string_reference;ref.argtypes=[ctypes.c_void_p,ctypes.c_size_t];ref.restype=ctypes.c_size_t
 verify_loaded_symbols(fd,{'json_string_size':native,'encoded_byte_size':helper});verify_loaded_symbols(rf,{'json_string_reference':ref})
 for i,cost in enumerate(table):assert helper(i)==cost
 for data in cases:
  assert len(data)<=1<<20;src=ctypes.create_string_buffer(data);old=src.raw
  expected=ref(src,len(data));observed=native(src,len(data))
  assert observed==expected==2+sum(table[b] for b in data) and src.raw==old
 verify_loaded_symbols(fd,{'json_string_size':native,'encoded_byte_size':helper})
report={'schema':'hepta.runtime.audit.json-string-size-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
'original_runtime_source_commit':commit,'original_runtime_source_sha256':sha(raw),'serde_json_crate_sha256':locked,
'serde_json_serializer_source_sha256':sha(serde_source),'serde_json_rlib_sha256':sha(serde_json.read_bytes()),'serde_rlib_sha256':sha(serde.read_bytes()),
'proof':proof,'all_actual_byte_table_calls':256,'actual_original_rust_writer_calls':len(cases),'actual_hia_native_string_calls':len(cases),
'max_input_bytes':max(map(len,cases)),'actual_input_unchanged':True,'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'rust_reference_sha256':sha(rust_so.read_bytes()),
'scope':'valid UTF-8 JSON string only, actual original serde writer, not general JSON serialization or UTF-8 validation',
'whole_machine_isa_proved':False,'production_activated':False,'installed_runtime_route':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
