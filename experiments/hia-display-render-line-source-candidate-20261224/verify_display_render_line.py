"""Exact original Rust display-line semantics under caller buffer contract."""
if not __debug__:raise SystemExit("active assertions required")
from contextlib import ExitStack
from pathlib import Path
import ctypes,_ctypes,hashlib,json,os,random,subprocess,sys
CORE,RUNTIME,SOURCE,RENDER_SOURCE,RUSTC,OUT=map(Path,sys.argv[1:7])
CORE=CORE.resolve();RUNTIME=RUNTIME.resolve();RUSTC=RUSTC.resolve()
OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());doc=p.as_dict()
previous=assemble_program(RENDER_SOURCE.read_bytes()).as_dict()
functions={f['name']:f for f in doc['functions']}
assert all(functions[f['name']]==f for f in previous['functions'])
f=functions['display_render_line'];blocks={b['id']:b for b in f['blocks']}
assert f['params']==[{'name':'index','type':'u64'},{'name':'content','type':'readbuf'},{'name':'out','type':'mutbuf'}]
assert f['returns']==['u32']
assert blocks['entry']['term']['then']['target']=='can_copy' and blocks['entry']['term']['else']['target']=='insufficient'
assert blocks['can_copy']['term']['then']['target']=='render_id' and blocks['can_copy']['term']['else']['target']=='insufficient'
assert blocks['entry']['ops'][-1]['op']=='compare.ge' and blocks['entry']['ops'][-1]['args']==['capacity','prefix']
assert blocks['can_copy']['ops'][0]['op']=='int.sub.wrap' and blocks['can_copy']['ops'][0]['args']==['cap','cp']
assert blocks['can_copy']['ops'][1]['op']=='compare.ge' and blocks['can_copy']['ops'][1]['args']==['remaining','cn']
assert [o['op'] for o in blocks['insufficient']['ops']]==['const']
assert [(b['id'],o['args']) for b in f['blocks'] for o in b['ops'] if o['op']=='buffer.store']==[('render_id',['ro','last','delim']),('copy_byte',['bo','at','byte'])]
assert blocks['render_id']['ops'][0]['attrs']=={'function':'line_id_render'}
assert blocks['render_id']['ops'][2]['attrs']=={'value':124}
assert blocks['copy_byte']['ops'][0]['op']=='buffer.load' and blocks['copy_byte']['ops'][0]['args']==['bc','bi']
assert blocks['copy_byte']['ops'][1]['op']=='int.add.wrap' and blocks['copy_byte']['ops'][1]['args']==['bp','bi']
assert blocks['copy_byte']['ops'][-1]['op']=='int.add.wrap' and blocks['copy_byte']['ops'][-1]['args']==['bi','one_next']
assert blocks['loop']['ops'][0]['op']=='compare.lt' and blocks['loop']['ops'][0]['args']==['li','ln']
assert blocks['copy_byte']['term']['target']=='loop'
B=lambda v:z3.BitVecVal(v,64)
n,cap,prefix,i=z3.BitVecs('n cap prefix i',64)
contract=z3.And(z3.UGE(prefix,B(5)),z3.ULE(prefix,B(24)),z3.ULE(cap,B(1<<20)),z3.ULE(n,B(1<<20)))
admitted=z3.And(contract,z3.UGE(cap,prefix),z3.UGE(cap-prefix,n))
inv=z3.And(admitted,z3.ULE(i,n));more=z3.ULT(i,n)
conditions=[
 ('preflight_subtraction_no_wrap',z3.And(contract,z3.UGE(cap,prefix),z3.UGT(cap-prefix,cap))),
 ('preflight_exact_total',z3.And(admitted,z3.UGT(prefix+n,cap))),
 ('total_no_wrap',z3.And(admitted,z3.ULT(prefix+n,prefix))),
 ('delimiter_in_capacity',z3.And(admitted,z3.Not(z3.ULT(prefix-B(1),cap)))),
 ('id_capacity_is_sufficient',z3.And(admitted,z3.ULT(cap,prefix-B(1)))),
 ('loop_copy_input_index',z3.And(inv,more,z3.UGE(i,n))),
 ('loop_copy_output_index',z3.And(inv,more,z3.UGE(prefix+i,cap))),
 ('loop_progress_no_wrap',z3.And(inv,more,z3.ULE(i+B(1),i))),
 ('loop_progress_invariant',z3.And(inv,more,z3.UGT(i+B(1),n))),
 ('loop_exact_exit',z3.And(inv,z3.Not(more),i!=n)),
 ('return_u32_exact',z3.And(admitted,z3.ZeroExt(32,z3.Extract(31,0,prefix+n))!=prefix+n)),
]
proof=[]
for name,c in conditions:
 s=z3.Solver();s.add(c);assert s.check()==z3.unsat,name;proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
commit='85b924cbff58002735a45a6c1c91338e5e89731f'
def source(path):
 b=subprocess.check_output(['git','-C',str(RUNTIME),'show',commit+':'+path]);assert b==(RUNTIME/path).read_bytes();return b
line=source('src/utils/line_hash.rs');trunc=source('src/utils/truncation.rs')
def extract(raw,name):
 start=raw.index(name);end=raw.index(b'\n}\n',start)+2;return raw[start:end]
parts=[extract(line,b'fn fnv1a_8('),extract(line,b'pub fn line_hash('),extract(line,b'pub fn line_id('),extract(trunc,b'fn render_line(')]
rs=OUT/'reference.rs';rs.write_bytes(b'\n'.join(parts)+b'''
#[no_mangle]
pub unsafe extern "C" fn display_reference(i:u64,p:*const u8,n:usize,out:*mut u8,cap:usize)->usize {
 let b=std::slice::from_raw_parts(p,n);
 let value=render_line(i as usize,std::str::from_utf8(b).unwrap());
 if value.len()>cap {return 0;}
 std::ptr::copy_nonoverlapping(value.as_ptr(),out,value.len());value.len()
}
''')
rust_so=OUT/'ref.so';subprocess.run([str(RUSTC),'--crate-type','cdylib','--edition=2021','-C','opt-level=3','-C','panic=abort',str(rs),'-o',str(rust_so)],check=True)
im=emit_program_machine(p,foreign_buffer_exports=(('display_render_line',1<<20),))
obj=OUT/'display.o';obj.write_bytes(im.object_bytes)
so=OUT/'display.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
rng=random.Random(20261231)
idx=[0,1,9,10,11,99,100,101,(1<<63)-1,1<<63,(1<<64)-1]
for k in range(1,20):idx.extend([10**k-1,10**k,10**k+1])
idx += [rng.getrandbits(64) for _ in range(5000)]
alphabet=['a','\n','\r','\0','é','灯','🧪','𝄞',' ','Z','|']
cases=[(i,''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,81))).encode()) for i in idx]
cases += [(0,b''),((1<<64)-1,b'x'*((1<<20)-24)),((1<<64)-1,b'x'*((1<<20)-23)),(0,b'x'*(1<<20)),(10,'灯🧪'.encode()*149792)]
U=ctypes.c_uint64;P=ctypes.c_void_p
counts={'native_calls':0,'rust_calls':0,'exact_outputs':0,'insufficient_no_writes':0,'unchanged_input':0,'unchanged_canaries':0}
with ExitStack() as stack:
 def load(data):
  fd,_=_sealed_executable(data);stack.callback(os.close,fd);assert os.pread(fd,len(data)+1,0)==data
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
  return fd,lib
 fd,hia=load(so.read_bytes());rf,rust=load(rust_so.read_bytes())
 native=hia.display_render_line;native.argtypes=[U,P,U,P,U];native.restype=U
 ref=rust.display_reference;ref.argtypes=[U,P,ctypes.c_size_t,P,ctypes.c_size_t];ref.restype=ctypes.c_size_t
 verify_loaded_symbols(fd,{'display_render_line':native});verify_loaded_symbols(rf,{'display_reference':ref})
 for i,data in cases:
  src=ctypes.create_string_buffer(data);original=src.raw
  expected=ctypes.create_string_buffer(len(data)+24);n=ref(i,src,len(data),expected,len(data)+24);counts['rust_calls']+=1
  assert len(data)+5<=n<=len(data)+24
  caps=sorted(set([0,min(n-1,1<<20),min(n,1<<20),min(n+9,1<<20)]))
  for cap in caps:
   mark=b'\xaa'*(cap+14);out=ctypes.create_string_buffer(mark,len(mark));ptr=ctypes.addressof(out)+7
   result=native(i,src,len(data),ptr,cap);counts['native_calls']+=1
   if cap<n:
    assert result==0 and out.raw==mark;counts['insufficient_no_writes']+=1
   else:
    assert result==n and out.raw[7:7+n]==expected.raw[:n]
    assert out.raw[:7]==mark[:7] and out.raw[7+n:]==mark[7+n:]
    counts['exact_outputs']+=1;counts['unchanged_canaries']+=1
   assert src.raw==original;counts['unchanged_input']+=1
 verify_loaded_symbols(fd,{'display_render_line':native})
report={'schema':'hepta.runtime.audit.display-render-line-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
 'exact_prior_helper_core_bodies':len(previous['functions']),'helper_source_sha256':sha(RENDER_SOURCE.read_bytes()),'proof':proof,
 'source_commit':commit,'original_rust_functions_sha256':[sha(a) for a in parts],
 'original_line_hash_sha256':sha(line),'original_truncation_sha256':sha(trunc),'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),
 'reference_sha256':sha(rust_so.read_bytes()),'actual_cases':len(cases),'counts':counts,'max_input_bytes':max(len(data) for _,data in cases),
 'scope':'valid UTF-8, valid disjoint caller allocations within original foreign wrapper extent; no original route change',
 'actual_file_edits':False,'whole_machine_isa_proved':False,'installed_runtime_route':False,'production_activated':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
