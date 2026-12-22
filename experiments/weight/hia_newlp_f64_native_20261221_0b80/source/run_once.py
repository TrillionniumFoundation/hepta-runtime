"""One frozen240-call native qualification; no Python model/gate/DP imports."""
from pathlib import Path
import ctypes,gzip,hashlib,json,mmap,os,resource,signal,stat,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'source'))
import base_driver as d
KEY='wsp0b80-native-f64-newLP-fixed177-20261221-v2'
TARGET='hia_residual85_f64_alpha1_v1'
OUT_MAGIC=int.from_bytes(b'HWSPGAO1','little')
GROUPS={}
COST={'real_gate_states':0,'Q_words_compared':0,'actions_compared':0,'trace_words_compared':0,
      'parent_Actor':0,'python_residual_forward':0,'value_DP':0,'optimizer':0}
def identity(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def fenv(libc):
 b=ctypes.create_string_buffer(32);d.need(libc.fegetenv(ctypes.byref(b))==0,'read hostfenv');return bytes(b)

def invoke(fn,case,ordinal,libc):
 wire=gzip.decompress(d.read_pin(case['wire']));d.need(identity(wire)==case['wire_logical'],'full logical wire')
 size=case['output_bytes'];d.need(0<len(wire)<=1<<20 and 64<=size<=1<<20,'bounded ABI')
 maps=[];oldround=libc.fegetround();d.need(oldround==0,'initial RNE')
 try:
  pages=[];addresses=[]
  for data in (wire,b'\xa5'*size):
   extent=((len(data)+64+4095)//4096)*4096
   mm=mmap.mmap(-1,extent,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
   maps.append(mm);d.COUNTS['mmap_created']+=1;mm[:]=b'\xcc'*extent;mm[32:32+len(data)]=data
   addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(mm)));pages.append(mm[:])
  d.need(addresses[0]+len(maps[0])<=addresses[1] or addresses[1]+len(maps[1])<=addresses[0],'nonoverlap live buffers')
  d.need(libc.mprotect(addresses[0],len(maps[0]),mmap.PROT_READ)==0,'readonly input');d.COUNTS['input_readonly']+=1
  d.need(libc.fesetround(case.get('ambient_round_mode',0))==0,'declared rounding mode')
  before=fenv(libc);d.PENDING={'case':case['name'],'ordinal':ordinal,'returned':False}
  d.event('before_native',case=case['name'],ordinal_in_cases=ordinal);d.COUNTS['native_intents']+=1
  c0,w0=time.process_time_ns(),time.monotonic_ns()
  status=int(fn(addresses[0]+32,len(wire),addresses[1]+32,size))
  elapsedw=time.monotonic_ns()-w0;elapsedc=time.process_time_ns()-c0
  after=fenv(libc);d.COUNTS['native_returns']+=1;d.PENDING['returned']=True
  d.need(libc.fesetround(0)==0,'restore RNE for evidence')
  ai=maps[0][:];ao=maps[1][:];body=ao[32:32+size]
  rec={'ordinal':ordinal,'name':case['name'],'kind':case['kind'],'states':case['states'],
       'returned_u64':status,'expected_status':case['status'],'high32':status>>32,
       'whole_input_unchanged':ai==pages[0],'input_before_page':identity(pages[0]),'input_after_page':identity(ai),
       'output_initial_page':identity(pages[1]),'output_actual_page':identity(ao),
       'canaries_unchanged':ao[:32]==pages[1][:32] and ao[32+size:]==pages[1][32+size:],
       'fenv_before_hex':before.hex(),'fenv_after_hex':after.hex(),'whole_fenv_preserved':before==after,
       'native_CPU_ns':elapsedc,'native_wall_ns':elapsedw}
  rec['output_gzip']=d.save('%03d.native.page.gz'%ordinal,gzip.compress(ao,mtime=0))
  rec['basic_pass']=(status==case['status'] and status>>32==0 and rec['whole_input_unchanged'] and rec['canaries_unchanged'] and rec['whole_fenv_preserved'])
  if case['kind']=='synthetic':
   rec['expected_body_equal']=body==d.read_pin(case['expected_output']);rec['passed']=rec['basic_pass'] and rec['expected_body_equal']
  else:
   n=case['states'];group=GROUPS.setdefault(case['group'],{'next':0,'trace':hashlib.sha256(),'active':0,'states':0,'complete':False});d.need(group['next']==case['group_part'] and not group['complete'],'ordered originalworld chunks');qexpect=gzip.decompress(d.read_pin(case['expected_q']));aexpect=d.read_pin(case['expected_actions'])
   d.need(identity(qexpect)==case['expected_q_logical'],'originalQ logical pin')
   q=bytearray();a=bytearray();trace=hashlib.sha256();active=0;fields=True;passthrough=True
   for i in range(n):
    row=body[64+i*1440:64+(i+1)*1440];q.extend(row[:48]);action=struct.unpack_from('<Q',row,56)[0]
    d.need(action<6,'native action range');a.append(action)
    z=struct.unpack_from('<Q',row,48)[0];on=struct.unpack_from('<Q',row,64)[0];active+=on;trace.update(row[72:]);group['trace'].update(row[72:])
    fields&=on in (0,1) and on==int(z>>63==0 and z&0x7fffffffffffffff!=0) and row[48:56]==row[1432:1440]
    mask=struct.unpack_from('<Q',wire,760+i*736+728)[0];fields&=bool(mask>>action&1)
    parent=wire[760+i*736+680:760+i*736+728];passthrough&=row[:8]==parent[:8] and row[16:48]==parent[16:48]
   group['next']+=1;group['active']+=active;group['states']+=n
   last=group['next']==case['group_parts'];whole_trace_ok=(group['trace'].hexdigest()==case['expected_trace_sha256'] and group['active']==case['expected_full_active'] and group['states']==case['original_states']) if last else True
   if last:group['complete']=whole_trace_ok
   header=struct.unpack_from('<8Q',body);expected_header=(OUT_MAGIC,1,n,1440,active,85,171,1)
   rec.update(header_exact=header==expected_header,Q6_equal=bytes(q)==qexpect,actions_equal=bytes(a)==aexpect,
              trace_sha256=trace.hexdigest(),expected_trace_sha256=case['expected_trace_sha256'],trace_equal=whole_trace_ok,whole_world_hash_checked=last,whole_world_trace_sha256=group['trace'].hexdigest() if last else None,
              active=active,expected_full_active=case['expected_full_active'],group_part=case['group_part'],group=case['group'],gate_fields_valid=fields,five_parentQ_words_passthrough=passthrough,
              actualQ_identity=identity(bytes(q)),actualActions_identity=identity(bytes(a)))
   rec['passed']=all([rec['basic_pass'],rec['header_exact'],rec['Q6_equal'],rec['actions_equal'],rec['trace_equal'],whole_trace_ok,fields,passthrough])
   COST['real_gate_states']+=n;COST['Q_words_compared']+=6*n;COST['actions_compared']+=n;COST['trace_words_compared']+=171*n
  d.save('%03d.CALL.json'%ordinal,d.raw_json(rec));d.event('after_native',case=case['name'],passed=rec['passed'])
  d.need(rec['passed'],'complete native comparison '+case['name']);d.PENDING=None;return rec
 finally:
  libc.fesetround(oldround)
  for mm in reversed(maps):mm.close();d.COUNTS['mmap_closed']+=1

def main(expected_sha):
 raw=(ROOT/'PROTOCOL.json').read_bytes();d.need(hashlib.sha256(raw).hexdigest()==expected_sha,'frozen protocol');p=json.loads(raw)
 d.need(p['key']==KEY and p['target']==TARGET,'exact key')
 d.need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated interpreter')
 d.need(str(Path(sys.executable).resolve())==p['host']['python']['path'],'pinned hostpython')
 d.need(os.uname().machine=='x86_64' and sys.byteorder=='little' and mmap.PAGESIZE==4096,'qualified host ABI')
 d.need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no alternate native owner selectors')
 for pin in p['pins']:d.read_pin(pin)
 out=Path(p['output']);d.need(not out.exists() and not (ROOT/'CLAIM.json').exists(),'unique unclaimed native event')
 d.need(os.statvfs(out.parent).f_bavail*os.statvfs(out.parent).f_frsize>=768<<20,'evidence space')
 with (ROOT/'CLAIM.json').open('xb') as f:f.write(d.raw_json({'key':KEY,'protocol_sha256':expected_sha,'pid':os.getpid(),'retry':False}));f.flush();os.fsync(f.fileno())
 out.mkdir(mode=0o700);d.OUT=out
 resource.setrlimit(resource.RLIMIT_CPU,(180,200));resource.setrlimit(resource.RLIMIT_AS,(768<<20,768<<20));resource.setrlimit(resource.RLIMIT_FSIZE,(16<<20,16<<20));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 os.sched_setaffinity(0,{p['cpu']});os.setpriority(os.PRIO_PROCESS,0,15);signal.alarm(240)
 result={'key':KEY,'passed':False,'protocol_sha256':expected_sha,'automatic_retry':False,'real_cases':[],'synthetic_cases':[]}
 try:
  d.event('inputs_checked',pins=len(p['pins']));build=d.compile_once(p)
  d.COUNTS['load_intents']+=1;library=ctypes.CDLL(str(out/'residual.so'),mode=os.RTLD_NOW|os.RTLD_LOCAL);d.COUNTS['load_returns']+=1
  fn=getattr(library,TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64
  libc=ctypes.CDLL(None);libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];libc.mprotect.restype=ctypes.c_int
  libc.fegetenv.argtypes=[ctypes.c_void_p];libc.fegetenv.restype=ctypes.c_int;libc.fegetround.restype=ctypes.c_int;libc.fesetround.argtypes=[ctypes.c_int];libc.fesetround.restype=ctypes.c_int
  cases=json.loads(d.read_pin(p['cases']));ordered=[c for c in cases if c['kind']=='synthetic']+[c for c in cases if c['kind']=='frozen177'];d.need(len(ordered)==240,'tenfixedfixtures+230realchunks')
  for i,c in enumerate(ordered):
   rec=invoke(fn,c,i,libc);result['synthetic_cases' if c['kind']=='synthetic' else 'real_cases'].append(rec)
   if c['kind']=='frozen177' and len(result['real_cases'])%25==0:print(json.dumps({'real_native_chunks_completed':len(result['real_cases']),'whole_worlds_completed':sum(v['complete'] for v in GROUPS.values()),'real_states_completed':COST['real_gate_states']}),flush=True)
  d.need(d.COUNTS['native_returns']==240 and COST['real_gate_states']==76984 and d.COUNTS['mmap_created']==d.COUNTS['mmap_closed']==480 and len(GROUPS)==177 and all(v['complete'] for v in GROUPS.values()),'complete240callsand177worlds')
  for pin in p['pins']:d.read_pin(pin)
  d.need(hashlib.sha256((ROOT/'PROTOCOL.json').read_bytes()).hexdigest()==expected_sha,'terminal protocol identity')
  result.update(passed=True,build_sha256=build['artifact_sha256'],build_bytes=build['artifact_bytes'],all_real_Q_actions_and_trace_hashes_equal=True,whole_original_worlds=177,native_real_chunks=230,
   exact_counts={'real_gate_multiplications':76984*85+2411,'real_gate_additions':76984*86+2411,'real_trace_words':76984*171},
   full_parent_Actor_requalified=False,new_model_quality_claim=False,candidate_decision='REJECT_FRESH64_REGRESSION',fresh64_result=p['fresh64_result'],
   scope='Native gate and argmax equivalence on frozen177 cached parent representations; no new parentActor orDP, quality conclusions remain the original qualification.')
 except BaseException as error:result['failure']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc(),'pending':d.PENDING}
 finally:
  result.update(counts=d.COUNTS,cost=COST,compiler_entries=d.ENTRIES,CPU_ns=time.process_time_ns()-d.START_CPU,wall_ns=time.monotonic_ns()-d.START_WALL,
   reaped_child_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
   max_rss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,output_bytes_before_result=d.WRITTEN)
  d.save('RESULT.json',d.raw_json(result));d.save('MANIFEST.json',d.raw_json({'files':{q.name:identity(q.read_bytes()) for q in out.iterdir() if q.is_file()},'self_excluded':True}))
  signal.alarm(0);print(json.dumps({'passed':result['passed'],'result':str(out/'RESULT.json'),'failure':result.get('failure')}),flush=True)
 return 0 if result['passed'] else 1

if __name__=='__main__':raise SystemExit(main(sys.argv[1]))
