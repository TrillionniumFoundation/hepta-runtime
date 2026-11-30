# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One real-adapter MCP inspection/edit/failed-gate/automatic-restore observation.

The fixed coordinate input is an engineering control, not held-out task data.
No production path is writable and no Runtime source/profile is modified.
"""
import ctypes,hashlib,json,math,os,pathlib,resource,selectors,signal,struct,subprocess,sys,time,traceback

ROOT=pathlib.Path(__file__).resolve().parent
SOURCE_SHA="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
SOURCE=ROOT/"workspace"/"actual-adapter.safetensors"
ACTUAL=ROOT/"actual_once"
LIMIT=60.0
PRCTL=ctypes.CDLL(None,use_errno=True).prctl
PRCTL.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
PRCTL.restype=ctypes.c_int
def sha(data):return hashlib.sha256(data).hexdigest()
def file_sha(path):
 h=hashlib.sha256()
 with path.open("rb") as f:
  for b in iter(lambda:f.read(65536),b""):h.update(b)
 return h.hexdigest()
def save(path,value):
 data=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 with path.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
 return sha(data)
def f32bits(v):return struct.pack("<f",v).hex()
def require(ok,label):
 if not ok:raise RuntimeError(label)

class Client:
 def __init__(self,binary,config,deadline):
  self.next_id=1;self.deadline=deadline;self.buffer=bytearray();self.calls=[]
  self.sent=(ACTUAL/"REQUESTS.jsonl").open("xb")
  self.received=(ACTUAL/"RESPONSES.jsonl").open("xb")
  self.err=(ACTUAL/"CONTROLLER.stderr").open("xb")
  affinity=min(os.sched_getaffinity(0))
  driver_pid=os.getpid()
  def setup():
   os.umask(0o077)
   os.sched_setaffinity(0,{affinity})
   if PRCTL(1,signal.SIGKILL,0,0,0)!=0:
    raise OSError(ctypes.get_errno(),"qualification controller parent-death binding failed")
   if os.getppid()!=driver_pid:
    raise RuntimeError("qualification driver vanished before controller exec")
  self.process=subprocess.Popen([str(binary),"mcp","--runtime-config",str(config),"--path",str(SOURCE.parent)],cwd="/",env={},stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.err,start_new_session=True,preexec_fn=setup)
  self.selector=selectors.DefaultSelector();self.selector.register(self.process.stdout,selectors.EVENT_READ)
  self.affinity=[affinity]
  try:
   self.request("initialize",{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"hepta-actual-adapter-isolated-qualification","version":"20261130.2"}})
   self.send({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
  except BaseException:
   self.close();raise
 def send(self,value):
  data=(json.dumps(value,separators=(",",":"),allow_nan=False)+"\n").encode()
  require(len(data)<1024*1024,"request larger than preregistered bound")
  self.sent.write(data);self.sent.flush()
  self.process.stdin.write(data);self.process.stdin.flush()
 def request(self,method,params):
  request_id=self.next_id;self.next_id+=1
  self.send({"jsonrpc":"2.0","id":request_id,"method":method,"params":params})
  while time.perf_counter()<self.deadline:
   while b"\n" in self.buffer:
    line,_,tail=self.buffer.partition(b"\n");self.buffer=bytearray(tail)
    self.received.write(line+b"\n");self.received.flush()
    value=json.loads(line)
    if value.get("id")!=request_id:continue
    require("error" not in value,"MCP protocol error: "+json.dumps(value))
    return value["result"]
   left=self.deadline-time.perf_counter()
   if left<=0:break
   if not self.selector.select(left):continue
   part=os.read(self.process.stdout.fileno(),65536)
   require(bool(part),"MCP EOF before response")
   self.buffer.extend(part)
   require(len(self.buffer)<=2*1024*1024,"MCP response exceeded observation bound")
  raise TimeoutError("preregistered 60 second total deadline")
 def call(self,name,args):
  started=time.perf_counter()
  result=self.request("tools/call",{"name":name,"arguments":args})
  self.calls.append({"name":name,"wall_seconds":time.perf_counter()-started,"result_is_error":result.get("isError",False)})
  require(result.get("isError") is not True,"native tool refused: "+json.dumps(result))
  texts=[x["text"] for x in result.get("content",[]) if x.get("type")=="text"]
  require(len(texts)==1,"expected one native JSON result")
  value=json.loads(texts[0]);save(ACTUAL/("%02d_%s.json"%(len(self.calls),name)),value)
  return value
 def close(self):
  if self.process.poll() is None:
   self.process.stdin.close()
   try:self.process.wait(timeout=min(2.0,max(0.0,self.deadline-time.perf_counter())))
   except subprocess.TimeoutExpired:
    os.killpg(self.process.pid,signal.SIGTERM)
    try:self.process.wait(timeout=min(2.0,max(0.0,self.deadline-time.perf_counter())))
    except subprocess.TimeoutExpired:
     os.killpg(self.process.pid,signal.SIGKILL);self.process.wait()
  self.selector.close();self.sent.close();self.received.close();self.err.close()

def run(binary,expected_binary):
 ACTUAL.mkdir(exist_ok=False)
 start=time.perf_counter();prior=resource.getrusage(resource.RUSAGE_CHILDREN)
 report={"schema":"hepta.qualification.actual-adapter-linux.v1","status":"RUNNING","source_sha256":SOURCE_SHA,"source_bytes":9988,"quality_claim":False,"heldout_examples":0,"gradient_steps":0,"training_steps":0,"production_mutations":0,"mac_profile_changes":0,"controller_source_commit":"d3d75c30719db966b004756f610007a7c723729e","binary_sha256":expected_binary,"fixed_coordinate_probe":True}
 client=None
 try:
  require(file_sha(binary)==expected_binary,"binary SHA mismatch")
  original=SOURCE.read_bytes()
  require(len(original)==9988 and sha(original)==SOURCE_SHA,"source SHA mismatch")
  require(SOURCE.stat().st_nlink==1 and SOURCE.stat().st_mode&0o222==0,"source copy must be singly linked and read only")
  config={"state_dir":str(ROOT/"runtime-state"),"controller_workspace_roots":[str(SOURCE.parent)],"hosts":{"disabled":{"ssh_target":"127.0.0.1","platform":"linux","execution_mode":"isolated","remote_state_dir":"/disabled","allow_execute":False,"allow_pty":False,"allow_write":False,"allow_job_network":False,"allowed_read_path_prefixes":[],"allowed_write_path_prefixes":[]}}}
  save(ROOT/"runtime-config.json",config)
  client=Client(binary,ROOT/"runtime-config.json",start+LIMIT)
  info=client.call("rea_inspect_model",{"path":str(SOURCE),"collection":"tensors","offset":0,"limit":256,"hash":"full"})
  require(info["source"]["full_sha256"]==SOURCE_SHA,"native full SHA mismatch")
  tensors=info["result"]["rows"]
  require(info["result"]["next_offset"] is None and info["result"]["total"]==len(tensors),"native tensor directory must be complete")
  eligible=[]
  for t in tensors:
   shape=[int(n) for n in t.get("shape",[])]
   if t.get("dtype")=="F32" and len(shape)==2 and all(1<=n<=4096 for n in shape) and math.prod(shape)<=16384 and t.get("storage_length_verified") is True:
    eligible.append((t["name"],shape,t))
  require(bool(eligible),"no admitted bounded rank-two F32 actual tensor")
  name,shape,tensor=sorted(eligible,key=lambda x:x[0])[0]
  rows,columns=shape
  length=rows*columns*4
  selected=client.call("rea_read_model",{"path":str(SOURCE),"expected_version":info["source"]["observed_version"],"expected_header_sha256":info["source"]["header_sha256"],"expected_full_sha256":SOURCE_SHA,"tensor_name":name,"offset":0,"length":length})
  # Exact field names are frozen from the shipped reader source.
  raw=bytes.fromhex(selected["result"]["bytes_hex"])
  require(len(raw)==length,"native tensor read length")
  weights=list(struct.unpack("<"+"f"*(rows*columns),raw))
  require(all(math.isfinite(v) for v in weights),"actual selected tensor nonfinite")
  normals=[i for i in range(rows*columns) if 0<((struct.unpack_from("<I",raw,4*i)[0]>>23)&255)<255]
  require(bool(normals),"selected actual tensor contains no normal F32")
  index=normals[0];column=index%columns;output=index//columns
  before_word=raw[index*4:index*4+4]
  after_word=struct.pack("<I",struct.unpack("<I",before_word)[0]^1)
  before_value=struct.unpack("<f",before_word)[0]
  after_value=struct.unpack("<f",after_word)[0]
  require(math.isfinite(after_value) and before_value!=after_value,"one-ULP edit must be finite and numerical")
  basis=[0.0]*columns;basis[column]=1.0
  oracle=[[v if v!=0.0 else 0.0 for v in (weights[r*columns+column] for r in range(rows))]]
  forward_args={"source":{"kind":"path","path":str(SOURCE),"expected_sha256":SOURCE_SHA,"tensor_name":name},"inputs":[basis],"bias":None}
  parent=client.call("weight_linear_forward",forward_args)
  require([[f32bits(v) for v in row] for row in parent["outputs"]]==[[f32bits(v) for v in row] for row in oracle],"parent coordinate forward mismatches exact selected bytes")
  delta=after_value-before_value
  request={"patch":{"path":str(SOURCE),"expected_sha256":SOURCE_SHA,"tensor_name":name,"edits":[{"index":index,"expected_hex":before_word.hex(),"replacement_hex":after_word.hex()}]},"inputs":[basis],"bias":None,"objective":{"kind":"squared_error","targets":parent["outputs"]},"minimum_gain":0.0,"constraints":[{"kind":"preserve","column":output,"max_absolute_change":0.0}],"max_update_l2_norm":abs(delta)}
  request_sha=save(ACTUAL/"GUARD_REQUEST_FROZEN_BEFORE_SUBMIT.json",request)
  guard=client.call("weight_guarded_linear_patch",request)
  require(guard["accepted"] is False and guard["outcome"]=="rejected_and_restored","native failure gate did not restore")
  require(guard["restoration_error"] is None and guard["evaluation_error"] is None,"native evaluation/restoration error")
  require(guard["primary_before"]==0.0 and guard["gain"]==-(delta*delta)/rows and guard["gain"]<0.0,"expected exact coordinate preservation loss")
  require(guard.get("durable_evaluation_receipt") is True and guard.get("current_durable_completion") is True,"guard journal completion is not durable")
  require(guard["candidate_constraint_violations"]==[0] and guard["parent_constraint_violations"]==[],"exact preservation constraint")
  require(guard["f32_update_budget_source_bytes_authenticated"] is True,"exact edit budget was not authenticated")
  journal_id=guard["journal_id"]
  require(journal_id.startswith("wgj1_") and len(journal_id)==69 and all(c in "0123456789abcdef" for c in journal_id[5:]),"unsafe journal identity")
  completion=ROOT/"runtime-state"/"weight-guard-journal-v1"/journal_id/"completion.json"
  require(file_sha(completion)==guard["completion_sha256"],"journal completion SHA mismatch")
  candidate_id=guard["candidate"]["artifact_id"];restored_id=guard["restoration"]["artifact_id"]
  require(candidate_id!=restored_id,"candidate and restored artifact IDs must differ")
  candidate=client.call("weight_linear_forward",{"source":{"kind":"artifact","artifact_id":candidate_id,"tensor_name":name},"inputs":[basis],"bias":None})
  restored=client.call("weight_linear_forward",{"source":{"kind":"artifact","artifact_id":restored_id,"tensor_name":name},"inputs":[basis],"bias":None})
  expected_outputs=[list(oracle[0])];expected_outputs[0][output]=after_value
  bits=lambda a:[[f32bits(v) for v in r] for r in a]
  require(bits(candidate["outputs"])==bits(expected_outputs),"candidate actual forward mismatch")
  require(bits(restored["outputs"])==bits(parent["outputs"]),"restored actual forward mismatch")
  state=ROOT/"runtime-state"/"weight-artifacts-v1"
  for identity in [candidate_id,restored_id]:
   require(identity.startswith("wa1_") and len(identity)==68 and all(c in "0123456789abcdef" for c in identity[4:]),"unsafe artifact identity")
  child_bytes=(state/candidate_id/"model.safetensors").read_bytes()
  restored_bytes=(state/restored_id/"model.safetensors").read_bytes()
  offset=int(tensor["file_offset"])+index*4
  expected_child=original[:offset]+after_word+original[offset+4:]
  require(original[offset:offset+4]==before_word,"native extent and input bytes differ")
  require(child_bytes==expected_child,"candidate differs outside exact declared word")
  require(restored_bytes==original,"restored bytes differ from original full adapter")
  require(SOURCE.read_bytes()==original,"original readonly source changed")
  require(candidate["source_sha256"]==sha(expected_child) and restored["source_sha256"]==SOURCE_SHA,"forward complete SHA mismatch")
  report.update({"status":"PASS","tensor_name":name,"shape":shape,"edit_index":index,"file_offset":offset,"expected_hex":before_word.hex(),"replacement_hex":after_word.hex(),"absolute_delta":abs(delta),"guard_request_file_sha256":request_sha,"candidate_id":candidate_id,"restored_id":restored_id,"candidate_sha256":sha(child_bytes),"restored_sha256":sha(restored_bytes),"only_declared_word_changed":True,"actual_changed_bytes":sum(a!=b for a,b in zip(original,child_bytes)),"full_restored_bytes_equal":True,"original_unchanged":True,"parent_coordinate_f32_words":bits(parent["outputs"]),"candidate_coordinate_f32_words":bits(candidate["outputs"]),"restored_coordinate_f32_words":bits(restored["outputs"]),"guard_gain":guard["gain"],"guard_primary_before":guard["primary_before"],"guard_primary_after":guard["primary_after"],"native_calls":client.calls,"native_forward_calls_source_count":6,"model_worker_invocations_source_count":10,"counts_scope":"Source-derived operation counts under normal successful guarded path, not syscall tracing","scope":"one real staged adapter, one F32 linear tensor, one predetermined one-ULP edit, coordinate preservation failure, automatic exact restoration; no task-quality or whole-model execution claim"})
 except BaseException as exc:
  report.update({"status":"FAIL","error":str(exc),"traceback":traceback.format_exc()})
 finally:
  if client is not None:
   client.close();report["controller_exit_code"]=client.process.returncode;report["cpu_affinity"]=client.affinity;report["native_calls"]=client.calls
  used=resource.getrusage(resource.RUSAGE_CHILDREN)
  report["wall_seconds"]=time.perf_counter()-start
  report["native_child_user_cpu_seconds"]=used.ru_utime-prior.ru_utime
  report["native_child_system_cpu_seconds"]=used.ru_stime-prior.ru_stime
  report["children_peak_rss_kib"]=used.ru_maxrss
  save(ACTUAL/"RESULT.json",report)
 print(json.dumps(report,sort_keys=True,allow_nan=False))
 return 0 if report["status"]=="PASS" else 1

if __name__=="__main__":
 if len(sys.argv)!=3:raise SystemExit("usage: observe_once.py BINARY SHA256")
 raise SystemExit(run(pathlib.Path(sys.argv[1]).resolve(),sys.argv[2]))
