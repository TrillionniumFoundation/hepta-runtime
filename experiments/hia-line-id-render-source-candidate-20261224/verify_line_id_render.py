"""Direct machine-code candidate for bounded line-ID string rendering."""
if not __debug__:raise SystemExit("active assertions required")
from contextlib import ExitStack
from pathlib import Path
import ctypes,_ctypes,hashlib,json,os,random,struct,subprocess,sys
CORE,RUNTIME,SOURCE,HASH_SOURCE,FORMAT_SOURCE,RUSTC,OUT=map(Path,sys.argv[1:8])
CORE=CORE.resolve();RUNTIME=RUNTIME.resolve();RUSTC=RUSTC.resolve()
OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());doc=p.as_dict()
prior_hash=assemble_program(HASH_SOURCE.read_bytes()).as_dict()
prior_format=assemble_program(FORMAT_SOURCE.read_bytes()).as_dict()
functions={f['name']:f for f in doc['functions']}
for f in prior_hash['functions']+prior_format['functions']:
    assert functions[f['name']]==f
f=functions['line_id_render']
assert f['params']==[{'name':'index','type':'u64'},{'name':'content','type':'readbuf'},{'name':'out','type':'mutbuf'}]
assert f['returns']==['u32']
blocks={b['id']:b for b in f['blocks']}
assert set(blocks)=={'entry','insufficient','prepare','loop','write_byte','done'}
assert [(b['id'],op['args']) for b in f['blocks'] for op in b['ops'] if op['op']=='buffer.store']==[('write_byte',['wout','at','byte'])]
assert [o['op'] for o in blocks['insufficient']['ops']]==['const']
assert blocks['entry']['term']=={'op':'branch','cond':'enough','then':{'target':'prepare','args':['index','content','out','n']},'else':{'target':'insufficient','args':['out']}}
assert blocks['entry']['ops'][-1]['args']==['cap','ns'] and blocks['entry']['ops'][-1]['op']=='compare.ge'
assert blocks['loop']['ops'][0]['args']==['li','ln'] and blocks['loop']['ops'][0]['op']=='compare.lt'
assert blocks['loop']['term']['then']['target']=='write_byte' and blocks['loop']['term']['else']['target']=='done'
assert blocks['write_byte']['ops'][-2]['attrs']=={'value':1}
assert blocks['write_byte']['ops'][-1]['op']=='int.add.wrap' and blocks['write_byte']['ops'][-1]['args']==['wi','one']
assert blocks['write_byte']['term']=={'op':'jump','target':'loop','args':['windex','wout','wn','wh','next']}

# Compose the previously verified equal helper bodies with the renderer's
# finite loop arithmetic. This is the source range/termination argument,
# not a proof of machine-code refinement or caller allocation validity.
n,cap,i=z3.BitVecs('n cap i',64)
B=lambda v:z3.BitVecVal(v,64)
domain=z3.And(z3.UGE(n,B(4)),z3.ULE(n,B(23)))
inv=z3.And(domain,z3.UGE(cap,n),z3.ULE(i,n))
more=z3.ULT(i,n)
checks=[
 ('entry_zero_invariant',z3.And(domain,z3.UGE(cap,n),z3.Not(z3.ULE(B(0),n)))),
 ('store_index_in_capacity',z3.And(inv,more,z3.Not(z3.ULT(i,cap)))),
 ('increment_preserves_upper_bound',z3.And(inv,more,z3.Not(z3.ULE(i+B(1),n)))),
 ('increment_no_wrap',z3.And(inv,more,z3.Not(z3.UGT(i+B(1),i)))),
 ('remaining_rank_decreases',z3.And(inv,more,z3.Not(z3.ULT(n-(i+B(1)),n-i)))),
 ('exit_exact_length',z3.And(inv,z3.Not(more),i!=n)),
 ('returned_u32_exact',z3.And(domain,z3.ZeroExt(32,z3.Extract(31,0,n))!=n)),
]
proof=[]
for name,condition in checks:
 s=z3.Solver();s.add(condition);assert s.check()==z3.unsat,name
 proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
commit='85b924cbff58002735a45a6c1c91338e5e89731f';path='src/utils/line_hash.rs'
raw=subprocess.check_output(['git','-C',str(RUNTIME),'show',commit+':'+path])
assert raw==(RUNTIME/path).read_bytes()
def extract(name):
 start=raw.index(name);end=raw.index(b'\n}\n',start)+2;return raw[start:end]
parts=[extract(b'fn fnv1a_8('),extract(b'pub fn line_hash('),extract(b'pub fn line_id(')]
rs=OUT/'reference.rs';rs.write_bytes(b'\n'.join(parts)+b'''
#[no_mangle]
pub unsafe extern "C" fn line_reference(i:u64,p:*const u8,n:usize,out:*mut u8,cap:usize)->usize {
 let b=std::slice::from_raw_parts(p,n);
 let value=line_id(i as usize,std::str::from_utf8(b).unwrap());
 if value.len()>cap {return 0;}
 std::ptr::copy_nonoverlapping(value.as_ptr(),out,value.len());value.len()
}
''')
rust_so=OUT/'ref.so';subprocess.run([str(RUSTC),'--crate-type','cdylib','--edition=2021','-C','opt-level=3','-C','panic=abort',str(rs),'-o',str(rust_so)],check=True)
im=emit_program_machine(p,foreign_buffer_exports=(('line_id_render',1<<20),))
obj=OUT/'renderer.o';obj.write_bytes(im.object_bytes)
so=OUT/'renderer.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
def spans(blob):
 shoff=struct.unpack_from('<Q',blob,40)[0];ss,num=struct.unpack_from('<HH',blob,58)
 sections=[struct.unpack_from('<II4QII2Q',blob,shoff+i*ss) for i in range(num)];rows={}
 for sec in sections:
  if sec[1]!=11:continue
  st=sections[sec[6]];names=blob[st[4]:st[4]+st[5]]
  for off in range(sec[4],sec[4]+sec[5],24):
   n,info,_,si,v,size=struct.unpack_from('<IBBHQQ',blob,off)
   if not size or not si or info&15!=2:continue
   name=names[n:names.index(b'\0',n)].decode();target=sections[si];at=target[4]+v-target[3]
   assert target[4]<=at and at+size<=target[4]+target[5];rows[name]=(v,blob[at:at+size])
 return rows
rng=random.Random(20261231)
indices=[0,1,9,10,11,99,100,101,(1<<63)-1,1<<63,(1<<64)-1]
for k in range(1,20):indices.extend([10**k-1,10**k,10**k+1])
indices += [rng.getrandbits(64) for _ in range(5000)]
alphabet=['a','\n','\r','\0','é','灯','🧪','𝄞',' ','Z']
cases=[(i,''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,81))).encode()) for i in indices]
cases += [(0,b''),((1<<64)-1,b'a'*(1<<20)),(10,'灯🧪'.encode()*149796)]
U=ctypes.c_uint64;P=ctypes.c_void_p;rows=spans(so.read_bytes())
counts={'native_calls':0,'rust_calls':0,'exact_outputs':0,'short_capacity_no_writes':0,'unchanged_input':0,'unchanged_tail_and_prefix':0}
with ExitStack() as stack:
 def load(data):
  fd,_=_sealed_executable(data);stack.callback(os.close,fd);assert os.pread(fd,len(data)+1,0)==data
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
  return fd,lib
 fd,hia=load(so.read_bytes());rf,rust=load(rust_so.read_bytes())
 native=hia.line_id_render;native.argtypes=[U,P,U,P,U];native.restype=U
 ref=rust.line_reference;ref.argtypes=[U,P,ctypes.c_size_t,P,ctypes.c_size_t];ref.restype=ctypes.c_size_t
 verify_loaded_symbols(fd,{'line_id_render':native});verify_loaded_symbols(rf,{'line_reference':ref})
 base=ctypes.cast(native,P).value-rows['line_id_render'][0]
 for name,(va,body) in rows.items():assert ctypes.string_at(base+va,len(body))==body,name
 for i,data in cases:
  src=ctypes.create_string_buffer(data);original=src.raw
  expected=ctypes.create_string_buffer(64);n=ref(i,src,len(data),expected,64);counts['rust_calls']+=1
  assert 4<=n<=23
  for cap in (0,n-1,n,n+9):
   raw_buf=ctypes.create_string_buffer(bytes([0xaa])*48,48);ptr=ctypes.addressof(raw_buf)+7
   result=native(i,src,len(data),ptr,cap);counts['native_calls']+=1
   if cap<n:
    assert result==0 and raw_buf.raw==bytes([0xaa])*48;counts['short_capacity_no_writes']+=1
   else:
    assert result==n and raw_buf.raw[7:7+n]==expected.raw[:n]
    assert raw_buf.raw[:7]==bytes([0xaa])*7 and raw_buf.raw[7+n:]==bytes([0xaa])*(41-n)
    counts['exact_outputs']+=1;counts['unchanged_tail_and_prefix']+=1
   assert src.raw==original;counts['unchanged_input']+=1
 for name,(va,body) in rows.items():assert ctypes.string_at(base+va,len(body))==body,name
report={'schema':'hepta.runtime.audit.line-id-render-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
 'hash_helper_source_sha256':sha(HASH_SOURCE.read_bytes()),'format_helper_source_sha256':sha(FORMAT_SOURCE.read_bytes()),
 'exact_core_helper_functions_identical':len(prior_hash['functions'])+len(prior_format['functions']),
 'source_loop_obligations':proof,'original_rust_source_sha256':sha(raw),'original_rust_source_commit':commit,
 'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'rust_reference_sha256':sha(rust_so.read_bytes()),
 'actual_cases':len(cases),'counts':counts,'loaded_symbol_spans':len(rows),'max_input_bytes':max(len(data) for _,data in cases),
 'caller_valid_allocations_required':True,'actual_file_edits':False,'installed_runtime_route':False,'production_activated':False,'whole_machine_isa_proved':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
