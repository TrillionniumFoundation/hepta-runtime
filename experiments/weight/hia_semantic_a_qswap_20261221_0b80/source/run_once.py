"""One native A-qswap qualification; never imports Actor, DP or candidates."""
from pathlib import Path
import ctypes,gzip,hashlib,json,mmap,os,resource,signal,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"source"))
import build_driver as d
KEY="wsp0b80-native-semantic-A-qswap-fixed177-20261221-v2"
TARGET="hia_endpoint_label_qswap_v1"
C={"real_worlds":0,"real_states":0,"Q_words_compared":0,"actions_compared":0,"swaps":0,"parent_Actor":0,"DP":0,"python_candidate":0,"fitting":0}
def pin(x):return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest()}
def fenv(libc):
 b=ctypes.create_string_buffer(32);d.need(libc.fegetenv(ctypes.byref(b))==0,"read fenv");return bytes(b)
def invoke(fn,c,ordinal,libc):
 wire=gzip.decompress(d.read_pin(c["wire"]));expected=gzip.decompress(d.read_pin(c["expected"]))
 d.need(pin(wire)==c["wire_logical"] and pin(expected)==c["expected_logical"],"logical input/gold pins")
 size=len(expected);d.need(0<len(wire)<=1<<20 and 64<=size<=1<<20,"original ABI bounds")
 maps=[];oldround=libc.fegetround();d.need(oldround==0,"initial RNE")
 try:
  pages=[];addresses=[]
  for body in (wire,b"\xa5"*size):
   extent=((len(body)+64+4095)//4096)*4096
   mm=mmap.mmap(-1,extent,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
   maps.append(mm);d.COUNTS["mmap_created"]+=1;mm[:]=b"\xcc"*extent;mm[32:32+len(body)]=body;addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(mm)));pages.append(mm[:])
  d.need(addresses[0]+len(maps[0])<=addresses[1] or addresses[1]+len(maps[1])<=addresses[0],"nonoverlapping live mappings")
  d.need(libc.mprotect(addresses[0],len(maps[0]),mmap.PROT_READ)==0,"readonly input");d.COUNTS["input_readonly"]+=1
  d.need(libc.fesetround(c.get("ambient_round_mode",0))==0,"frozen ambient rounding")
  before=fenv(libc);d.PENDING={"case":c["name"],"ordinal":ordinal,"returned":False};d.event("before_native",case=c["name"]);d.COUNTS["native_intents"]+=1
  c0,w0=time.process_time_ns(),time.monotonic_ns();status=int(fn(addresses[0]+32,len(wire),addresses[1]+32,size));wall=time.monotonic_ns()-w0;cpu=time.process_time_ns()-c0
  after=fenv(libc);d.COUNTS["native_returns"]+=1;d.PENDING["returned"]=True;d.need(libc.fesetround(0)==0,"restore RNE")
  ai,ao=maps[0][:],maps[1][:];body=ao[32:32+size]
  rec={"ordinal":ordinal,"name":c["name"],"kind":c["kind"],"states":c["states"],"status":status,"expected_status":c["status"],"high32":status>>32,"native_CPU_ns":cpu,"native_wall_ns":wall,"whole_input_unchanged":ai==pages[0],"input_before_page":pin(pages[0]),"input_after_page":pin(ai),"output_initial_page":pin(pages[1]),"output_actual_page":pin(ao),"canaries_unchanged":ao[:32]==pages[1][:32] and ao[32+size:]==pages[1][32+size:],"whole_fenv_preserved":before==after,"fenv_before_hex":before.hex(),"fenv_after_hex":after.hex(),"full_expected_body_equal":body==expected}
  rec["output_gzip"]=d.save("%03d.native.page.gz"%ordinal,gzip.compress(ao,mtime=0))
  rec["passed"]=status==c["status"] and status>>32==0 and all(rec[k] for k in ("whole_input_unchanged","canaries_unchanged","whole_fenv_preserved","full_expected_body_equal"))
  if c["kind"]=="frozen177":
   n=c["states"];acts=bytearray();swaps=0;passthrough=True;legal=True;unique=True
   for i in range(n):
    r=body[64+64*i:64+64*(i+1)];old=wire[64+72*i:64+72*(i+1)];a,flag=struct.unpack_from("<2Q",r,48);d.need(a<6 and flag in (0,1),"native output domains");acts.append(a);swaps+=flag
    passthrough &= r[:32]==old[:32] and r[32:48]==(old[40:48]+old[32:40] if flag else old[32:48])
    mask=struct.unpack_from("<Q",old,56)[0];legal &= bool(mask>>a&1)
    parent=struct.unpack_from("<Q",old,64)[0];unique &= (flag==int(a!=parent)) and (not flag or {a,parent}=={4,5})
   rec.update(actions_equal_actual_semantic=bytes(acts)==d.read_pin(c["expected_actions"]),all_Q_words_exact_passthrough_or_swap=passthrough,all_actions_legal=legal,exact_swap_fields=unique,swaps=swaps)
   rec["passed"] &= rec["actions_equal_actual_semantic"] and passthrough and legal and unique and swaps==c["expected_swaps"]
   C["real_worlds"]+=1;C["real_states"]+=n;C["Q_words_compared"]+=6*n;C["actions_compared"]+=n;C["swaps"]+=swaps
  elif status:
   rec["preflight_failure_entire_output_unchanged"]=ao==pages[1];rec["passed"] &= rec["preflight_failure_entire_output_unchanged"]
  d.save("%03d.CALL.json"%ordinal,d.raw_json(rec));d.event("after_native",case=c["name"],passed=rec["passed"]);d.need(rec["passed"],"native full-byte qualification "+c["name"]);d.PENDING=None;return rec
 finally:
  libc.fesetround(oldround)
  for mm in reversed(maps):mm.close();d.COUNTS["mmap_closed"]+=1
def main(sha):
 raw=(ROOT/"PROTOCOL.json").read_bytes();d.need(pin(raw)["sha256"]==sha,"frozen protocol");p=json.loads(raw)
 d.need(p["key"]==KEY and p["target"]==TARGET,"unique event");d.need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"isolated interpreter")
 d.need(str(Path(sys.executable).resolve())==p["host"]["python"]["path"] and os.uname().machine=="x86_64" and sys.byteorder=="little" and mmap.PAGESIZE==4096,"host ABI")
 d.need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"no alternate compiler owner selectors")
 for x in p["pins"]:d.read_pin(x)
 out=Path(p["output"]);d.need(not out.exists() and not (ROOT/"CLAIM.json").exists(),"new event never retried");d.need(os.statvfs(out.parent).f_bavail*os.statvfs(out.parent).f_frsize>=64<<20,"evidence space")
 with (ROOT/"CLAIM.json").open("xb") as f:f.write(d.raw_json({"key":KEY,"protocol_sha256":sha,"pid":os.getpid(),"automatic_retry":False}));f.flush();os.fsync(f.fileno())
 out.mkdir(mode=0o700);d.OUT=out
 resource.setrlimit(resource.RLIMIT_CPU,(120,130));resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20));resource.setrlimit(resource.RLIMIT_FSIZE,(16<<20,16<<20));resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.sched_setaffinity(0,{p["cpu"]});os.setpriority(os.PRIO_PROCESS,0,15);signal.alarm(180)
 result={"schema":"hepta.hia.semantic-A-qswap.actual.v1","key":KEY,"protocol_sha256":sha,"passed":False,"automatic_retry":False,"calls":[],"candidate_decision":p["candidate_decision"],"semantic_result":p["semantic_result"],"model_quality_claim":False,"parent_Actor_requalified":False,"production_admission":False}
 try:
  d.event("inputs_checked",pins=len(p["pins"]));build=d.compile_once(p)
  d.COUNTS["load_intents"]+=1;library=ctypes.CDLL(str(out/"endpoint_swap.so"),mode=os.RTLD_NOW|os.RTLD_LOCAL);d.COUNTS["load_returns"]+=1;fn=getattr(library,TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64
  libc=ctypes.CDLL(None);libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];libc.mprotect.restype=ctypes.c_int;libc.fegetenv.argtypes=[ctypes.c_void_p];libc.fegetenv.restype=ctypes.c_int;libc.fegetround.restype=ctypes.c_int;libc.fesetround.argtypes=[ctypes.c_int];libc.fesetround.restype=ctypes.c_int
  cases=json.loads(d.read_pin(p["cases"]));d.need(len(cases)==p["counts"]["total_native_calls"],"all frozen cases")
  for i,c in enumerate(cases):result["calls"].append(invoke(fn,c,i,libc))
  d.need(C["real_worlds"]==177 and C["real_states"]==76984 and C["swaps"]==p["counts"]["expected_swaps"],"complete actual A");d.need(d.COUNTS["native_returns"]==len(cases) and d.COUNTS["mmap_created"]==d.COUNTS["mmap_closed"]==2*len(cases),"all calls/maps")
  for x in p["pins"]:d.read_pin(x)
  d.need(pin((ROOT/"PROTOCOL.json").read_bytes())["sha256"]==sha,"terminal protocol unchanged")
  result.update(passed=True,ELF_sha256=build["artifact_sha256"],ELF_bytes=build["artifact_bytes"],compiler_implementation_sha256=build["implementation_sha256"],all177_Q_words_and_actual_A_actions_equal=True)
 except BaseException as e:result["failure"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc(),"pending":d.PENDING}
 finally:
  result.update(counts=dict(d.COUNTS),scientific_counts=dict(C),compiler_entries=dict(d.ENTRIES),CPU_ns=time.process_time_ns()-d.START_CPU,wall_ns=time.monotonic_ns()-d.START_WALL,child_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,max_rss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
  d.save("RESULT.json",d.raw_json(result));d.save("MANIFEST.json",d.raw_json({"self_excluded":True,"files":{q.name:pin(q.read_bytes()) for q in sorted(out.iterdir()) if q.is_file()}}));signal.alarm(0)
  print(json.dumps({"passed":result["passed"],"result":str(out/"RESULT.json"),"failure":result.get("failure"),"counts":C},sort_keys=True),flush=True)
 return 0 if result["passed"] else 1
if __name__=="__main__":raise SystemExit(main(sys.argv[1]))
