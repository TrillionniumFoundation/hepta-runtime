"""Display-window HIA planner against original Rust view and truncation output."""
if not __debug__:raise SystemExit("active assertions required")
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,subprocess,sys
CORE,RUNTIME,SOURCE,DISPLAY_SO,RUSTC,OUT=map(Path,sys.argv[1:7])
CORE=CORE.resolve();RUNTIME=RUNTIME.resolve();RUSTC=RUSTC.resolve();OUT.mkdir(exist_ok=False)
sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(DISPLAY_SO.read_bytes())=='e19d5ed1a9454d3e6e456c65c42920e048bb9f476dd5050df4e3cc32523f3a11'
p=assemble_program(SOURCE.read_bytes());doc=p.as_dict();fn={f['name']:f for f in doc['functions']}
B=lambda v:z3.BitVecVal(v,64)
def evalfn(name,values):
 f=fn[name];assert len(f['blocks'])==1
 env={k['name']:v for k,v in zip(f['params'],values,strict=True)}
 for op in f['blocks'][0]['ops']:
  kind=op['op'];a=[env[x] for x in op['args']];out=op['out'][0]
  if kind=='const':v=B(op['attrs']['value'])
  elif kind=='int.cast':assert op['attrs']=={'mode':'wrap'};v=a[0]
  elif kind=='int.sub.wrap':v=a[0]-a[1]
  elif kind=='int.mul.wrap':v=a[0]*a[1]
  elif kind=='int.div.checked':assert a[1].as_long()==3;v=z3.UDiv(*a)
  elif kind=='compare.eq':v=a[0]==a[1]
  elif kind=='compare.gt':v=z3.UGT(*a)
  elif kind=='compare.ge':v=z3.UGE(*a)
  elif kind=='compare.le':v=z3.ULE(*a)
  elif kind=='bool.or':v=z3.Or(*a)
  elif kind=='select':v=z3.If(*a)
  else:raise ValueError(kind)
  env[out['name']]=v
 return env[f['blocks'][0]['term']['values'][0]]
total,start,end,max_lines=z3.BitVecs('total start end max_lines',64)
first=z3.If(start==B(0),B(0),start-B(1));last=z3.If(end==B(-1),total,z3.If(z3.ULT(end,total),end,total))
status=z3.If(z3.UGE(first,total),B(1),z3.If(z3.UGT(first,last),B(2),B(0)))
remaining=total-last;marker=z3.If(status!=B(0),B(0),z3.If(remaining!=B(0),B(2),z3.If(first!=B(0),B(1),B(0))))
full=z3.ULE(total,max_lines);valid=z3.And(max_lines!=B(0),z3.ULE(max_lines,B((1<<63)-1)))
head=z3.UDiv(max_lines*B(2),B(3));tail=max_lines-head-B(1)
expected={'range_first':first,'range_last':last,'range_status':status,'range_marker':marker,
'smart_status':z3.If(full,B(0),z3.If(valid,B(1),B(2))),
'smart_head':z3.If(full,total,z3.If(valid,head,B(0))),
'smart_tail':z3.If(z3.And(z3.Not(full),valid),tail,B(0)),
'smart_hidden':z3.If(z3.And(z3.Not(full),valid),total-head-tail,B(0))}
proof=[]
for name,v in expected.items():
 actual=evalfn(name,[total,start,end] if name.startswith('range_') else [total,max_lines])
 s=z3.Solver();s.set(timeout=15000);s.add(actual!=v);assert s.check()==z3.unsat,name
 proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
commit='85b924cbff58002735a45a6c1c91338e5e89731f'
def source(path):
 b=subprocess.check_output(['git','-C',str(RUNTIME),'show',commit+':'+path]);assert b==(RUNTIME/path).read_bytes();return b
line=source('src/utils/line_hash.rs');trunc=source('src/utils/truncation.rs')
def extract(raw,name):
 start=raw.index(name);end=raw.index(b'\n}\n',start)+2;return raw[start:end]
parts=[extract(line,b'fn fnv1a_8('),extract(line,b'pub fn line_hash('),extract(line,b'pub fn line_id('),extract(trunc,b'fn render_line('),extract(trunc,b'pub fn format_content_with_line_numbers('),extract(trunc,b'pub fn format_extracted_content_smart(')]
rs=OUT/'reference.rs';rs.write_bytes(b'\n'.join(parts)+'''
#[no_mangle]
pub unsafe extern "C" fn window_reference(kind:u64,total:usize,start:usize,end:i64,max_lines:usize,source_start:usize,out:*mut u8,cap:usize)->usize {
 let values:Vec<String>=(0..total).map(|i|format!("line-{i}|灯")).collect();
 let lines:Vec<&str>=values.iter().map(String::as_str).collect();
 let result=if kind==0 {format_content_with_line_numbers(&lines,source_start,Some((start,end)))}
 else {format_extracted_content_smart(&lines,source_start,Some(max_lines))};
 assert!(result.len()<=cap);
 std::ptr::copy_nonoverlapping(result.as_ptr(),out,result.len());result.len()
}
'''.encode())
rust_so=OUT/'ref.so';subprocess.run([str(RUSTC),'--crate-type','cdylib','--edition=2021','-C','opt-level=3','-C','panic=abort','-C','overflow-checks=yes',str(rs),'-o',str(rust_so)],check=True)
zero_rs=OUT/'zero_budget.rs'
zero_rs.write_bytes(b'\n'.join(parts)+b'''
fn main() {
 let zero=std::panic::catch_unwind(||format_extracted_content_smart(&["one"],1,Some(0)));
 assert!(zero.is_err());
 assert!(format_extracted_content_smart(&[],1,Some(0)).is_empty());
 assert_eq!(format_extracted_content_smart(&["one","two"],1,Some(1)),"[...2 lines more]");
 println!("original-zero-budget-panic-confirmed; empty-zero-valid; one-budget-valid");
}
''')
zero_bin=OUT/'zero_budget'
subprocess.run([str(RUSTC),'--edition=2021','-C','overflow-checks=yes',str(zero_rs),'-o',str(zero_bin)],check=True)
zero_observation=subprocess.run([str(zero_bin.resolve())],capture_output=True,check=True)
assert zero_observation.stdout==b'original-zero-budget-panic-confirmed; empty-zero-valid; one-budget-valid\n'
assert b'attempt to subtract with overflow' in zero_observation.stderr
im=emit_program_machine(p);obj=OUT/'planner.o';obj.write_bytes(im.object_bytes)
so=OUT/'planner.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
U=ctypes.c_uint64;P=ctypes.c_void_p;I=ctypes.c_int64;S=ctypes.c_size_t
rng=random.Random(20261231)
range_cases=[(t,s,e) for t in (0,1,2,5,50) for s in (0,1,t,t+1,(1<<64)-1) for e in (-(1<<63),-3,-2,-1,0,1,t,t+1,(1<<63)-1)]
range_cases += [(rng.randrange(0,51),rng.randrange(0,60),rng.randrange(-5,60)) for _ in range(2000)]
smart_cases=[(t,m) for t in (0,1,2,3,5,50) for m in (0,1,2,3,4,5,49,50,51,(1<<64)-1)]
smart_cases += [(rng.randrange(0,51),rng.randrange(0,60)) for _ in range(2000)]
counts={'native_planner_calls':0,'native_display_calls':0,'actual_rust_window_calls':0,'byte_equal_outputs':0,'invalid_smart_budget_refusals':0}
with ExitStack() as stack:
 def load(data):
  fd,_=_sealed_executable(data);stack.callback(os.close,fd);assert os.pread(fd,len(data)+1,0)==data
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
  return fd,lib
 fd,hia=load(so.read_bytes());df,display=load(DISPLAY_SO.read_bytes());rf,rust=load(rust_so.read_bytes())
 native={}
 for name in expected:
  q=getattr(hia,name);q.argtypes=[U,U,I] if name.startswith('range_') else [U,U];q.restype=U;native[name]=q
 verify_loaded_symbols(fd,native)
 render=display.display_render_line;render.argtypes=[U,P,U,P,U];render.restype=U;verify_loaded_symbols(df,{'display_render_line':render})
 ref=rust.window_reference;ref.argtypes=[U,S,S,I,S,S,P,S];ref.restype=S;verify_loaded_symbols(rf,{'window_reference':ref})
 def lineout(i,source_start):
  content=f'line-{i}|灯'.encode();inp=ctypes.create_string_buffer(content);out=ctypes.create_string_buffer(128)
  n=render(source_start+i,inp,len(content),out,128);assert 5<=n<=128
  counts['native_display_calls']+=1;return out.raw[:n]
 def reference(kind,t,s,e,m,source_start):
  out=ctypes.create_string_buffer(8192);n=ref(kind,t,s,e,m,source_start,out,8192)
  counts['actual_rust_window_calls']+=1;return out.raw[:n]
 for t,s,e in range_cases:
  source_start=rng.randrange(1,1<<34)
  first,last,status,marker=(native[k](t,s,e) for k in ('range_first','range_last','range_status','range_marker'))
  counts['native_planner_calls']+=4
  if status==1:out=f'Start line {s} exceeds content length ({t} lines)'.encode()
  elif status==2:out=f'Start line {s} must be less than or equal to end line {e}'.encode()
  else:
   assert status==0 and first<t and first<=last<=t
   items=[lineout(i,source_start) for i in range(first,last)]
   if marker==1:items.append(f'[end of file, {t} lines total]'.encode())
   elif marker==2:items.append(f'[... {t-last} more lines, {t} total]'.encode())
   else:assert marker==0
   out=b'\n'.join(items)
  assert out==reference(0,t,s,e,0,source_start),(t,s,e,status,marker)
  counts['byte_equal_outputs']+=1
 for t,m in smart_cases:
  source_start=rng.randrange(1,1<<34)
  status,head,tail,hidden=(native[k](t,m) for k in ('smart_status','smart_head','smart_tail','smart_hidden'))
  counts['native_planner_calls']+=4
  if status==2:
   assert t>m and m==0;assert head==tail==hidden==0
   counts['invalid_smart_budget_refusals']+=1;continue
  if status==0:assert head==t and tail==hidden==0;items=[lineout(i,source_start) for i in range(t)]
  else:
   assert status==1 and head+tail+hidden==t
   items=[lineout(i,source_start) for i in range(head)]
   items.append(f'[...{hidden} lines more]'.encode())
   items += [lineout(i,source_start) for i in range(t-tail,t)]
  out=b'\n'.join(items)
  assert out==reference(1,t,0,0,m,source_start),(t,m,status,head,tail,hidden)
  counts['byte_equal_outputs']+=1
 verify_loaded_symbols(fd,native);verify_loaded_symbols(df,{'display_render_line':render})
report={'schema':'hepta.runtime.audit.display-window-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
 'proof':proof,'original_rust_source_commit':commit,'original_rust_functions_sha256':[sha(x) for x in parts],
 'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'display_dependency_sha256':sha(DISPLAY_SO.read_bytes()),
 'actual_range_cases':len(range_cases),'actual_smart_cases':len(smart_cases),'counts':counts,
 'scope':'pure planner, native display-line dependency; marker/error strings composed by harness; no actual file edits',
 'invalid_smart_budget_policy':'explicit refusal when nonempty and max_display_lines is zero; original arithmetic underflow separately confirmed in an isolated Rust executable',
 'original_zero_budget_panic_actual':True,'original_empty_zero_and_one_budget_actual':True,'original_zero_budget_stdout_sha256':sha(zero_observation.stdout),'production_activated':False,'installed_runtime_route':False,'whole_machine_isa_proved':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
