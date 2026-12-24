#!/usr/bin/env python3
"""Source-only serializer interoperability; inert objects never launch a Worker or publish a lease."""
import copy,errno,hashlib,json,os,stat,struct,sys,time,types,unittest,uuid
from pathlib import Path
SOURCE_ROOT=Path(sys.argv[3])/"src/mcp/runtime"
observer=Path(sys.argv[1]);observer_raw=observer.read_bytes()
assert hashlib.sha256(observer_raw).hexdigest()==sys.argv[2]
v={"__name__":"inert_installed_success_observer"}
exec(compile(observer_raw,str(observer),"exec",dont_inherit=True,optimize=0),v)
SOURCE_BYTES={}
def original_module(filename):
 raw=(SOURCE_ROOT/filename).read_bytes();SOURCE_BYTES[filename]=raw
 scope={"__name__":"source_only_"+filename[:-3]}
 exec(compile(raw,str(SOURCE_ROOT/filename),"exec",dont_inherit=True,optimize=0),scope)
 return scope
p=original_module("hia_native_read_success_protocol.py")
c=original_module("hia_native_read_success_custody.py")
t=original_module("hia_native_read_release_terminal.py")
m=original_module("hia_native_read_success_manager.py")
REAL_OS=os
FORBIDDEN=[]
def deny_native(event,args):
 if event in ("subprocess.Popen","os.fork","os.exec","os.posix_spawn","mmap.__new__","ctypes.dlopen"):
  FORBIDDEN.append(event);raise AssertionError("source control cannot execute native/manager work: "+event)
sys.addaudithook(deny_native)
def h(raw):return hashlib.sha256(raw).hexdigest()
def binary(raw):return hashlib.sha256(raw).digest()
def canonical(o):return (json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False)+"\n").encode()
def wire(o):return canonical(o)[:-1]
def digest(label):return h(label.encode())
def fixture(removed_unit=False):
 pair={"core":{"commit":"c"*40,"tree":"d"*40},"runtime":{"commit":"e"*40,"tree":"f"*40}}
 authority={"host":"inert-host","ssh_target":"inert-host-alias","remote_state_dir":"/inert/state","remote_store_dir":"/inert/store"}
 uid=1000;gid=1000;job_id="inert-original-01";owner_key="hia-agent-"+digest("owner-key")
 params={"host":authority["host"],"executable":"/inert/original-native-read","args":["--source-only"],
  "cwd":None,"env":{},"stdin":None,"timeout_seconds":20,"cpu_quota_percent":None,"memory_max_bytes":None,"nice":None,
  "idempotency_key":owner_key}
 subject=canonical({"schema":"inert.source-control.subject.v1","source_only":True}).decode()
 ledger_json=canonical({"schema":"inert.source-control.ledger.v1","source_only":True}).decode()
 ledger={"config_path":"/inert/ledger/config.json","config_sha256":h(ledger_json.encode()),"config_json":ledger_json}
 installation={"schema":"hepta.hia.worker-manager-installation.v1","profile":"same-boot-system-manager-installed-gateway-development-v1",
  "runtime_commit":pair["runtime"]["commit"],"runtime_tree":pair["runtime"]["tree"],"core_commit":pair["core"]["commit"],
  "operator_uid":uid,"operator_gid":gid}
 installation_raw=canonical(installation)
 manifest={"schema":"hepta.hia.worker-terminal-success-native-manifest.v1","profile":v["INSTALLED_SUCCESS_PROFILE"],
  "compiler_sha256":v["SUCCESS_COMPILER"],"cold_qualified":False,"whole_stack_closure":False}
 for label in ("policy_source","policy_image","compiler_input","compiler_output","compiler_receipt","manager_installation"):
  sha=v["SUCCESS_SOURCE"] if label in ("policy_source","compiler_input") else v["SUCCESS_IMAGE"] if label=="policy_image" else h(installation_raw) if label=="manager_installation" else digest(label)
  manifest[label]={"path":"/inert/terminal/"+label,"sha256":sha}
 manifest_raw=canonical(manifest)
 selection={"profile":v["INSTALLED_SUCCESS_PROFILE"],"manifest":"/inert/terminal/manifest.json","manifest_sha256":h(manifest_raw)}
 owner={"schema":"hepta.hia.worker-release-request-owner.v2","owner_key":owner_key,"job_id":job_id,"authority":authority,
  "tool":"h_read_file","transport_arguments":{"path":"/inert/input.txt"},
  "prepared":{"params":params,"profile":{"limits":{"wall_seconds":20}}},
  "capture":{"subject_json":subject},"lease_subject":{"subject_sha256":h(subject.encode()),"collection_sha256":digest("collection"),
   "inventory_sha256":digest("inventory"),"authority_sha256":h(wire(authority))},
  "ledger":ledger,"terminal":{"selection":selection,"manifest_json":manifest_raw.decode()},"manager_scope":v["INSTALLED_SUCCESS_SCOPE"]}
 owner_raw=wire(owner);rd=h(wire({k:params[k] for k in v["REQUEST_KEYS"]}))
 job={"id":job_id,"host":authority["host"],"ssh_target":authority["ssh_target"],"execution_mode":"operator",
  "unit":"hepta-runtime-job-"+job_id,"remote_job_dir":authority["remote_state_dir"]+"/jobs/"+job_id,"idempotency_key":owner_key,
  "request_digest":rd,"request_fingerprint":int(rd[:16],16),"executable":params["executable"],"args":params["args"],
  "cwd":None,"env_keys":[],"launch_state":"launched","launch_error":None,"system_jobctl":False,"manager_scope":v["INSTALLED_SUCCESS_SCOPE"]}
 release={"schema":"hepta.hia.worker-release-lease.v1","owner_key":owner_key,"job_id":job_id,
  "subject_sha256":owner["lease_subject"]["subject_sha256"],"authority_sha256":owner["lease_subject"]["authority_sha256"]}
 b={"owner_key":owner_key,"owner_sha256":h(owner_raw),"job_id":job_id,"job_dir":job["remote_job_dir"],"unit":job["unit"],
  "request_digest":rd,**owner["lease_subject"],"lease_sha256":h(wire(release)),
  "job_sha256":h(b"hepta.hia.worker-release-job.v1\0"+job_id.encode())}
 q={"schema":"hepta.hia.worker-terminal-success-custody-request.v1","bindings":b,"ledger":ledger,"terminal":owner["terminal"],
  "timeout_seconds":15,"custody_seconds":80}
 nonce="1"*32;invocation="2"*32;boot="12345678-1234-1234-1234-123456789abc";supervisor_pid=12345
 sources={"protocol":SOURCE_BYTES["hia_native_read_success_protocol.py"].decode(),"custody":SOURCE_BYTES["hia_native_read_success_custody.py"].decode(),
  "manager":SOURCE_BYTES["hia_native_read_success_manager.py"].decode(),"terminal":SOURCE_BYTES["hia_native_read_release_terminal.py"].decode(),
  "native":"# Inert source control: native image is never loaded.\n","capture":"# Inert capture IO.\n","directory":"# Inert directory IO.\n"}
 manager_authority={"schema":"hepta.hia.worker-installed-manager-authority.v1","manager_source_sha256":h(sources["manager"].encode()),
  "source_closure_sha256":h(canonical(sources)),"sudo":{"source_only":True},"configuration":installation,
  "installation":{"path":manifest["manager_installation"]["path"],"sha256":h(installation_raw),"uid":0,"gid":0,"mode":0o644},
  "members":{}}
 request={"job_id":job_id,"job_dir":b["job_dir"],"unit":b["unit"],"request_digest":rd,"launch_nonce":nonce,"timeout_seconds":20,
  "hia_worker_cgroup_protocol":1,"manager_scope":v["INSTALLED_SUCCESS_SCOPE"],
  "hia_worker_release":{"subject_json":subject,"subject_sha256":b["subject_sha256"]},
  "hia_worker_terminal":q,"hia_worker_terminal_sources":sources}
 parent="hiaworker"+h(canonical({k:request[k] for k in ("job_id","launch_nonce","request_digest")}))[:32]+".slice"
 request["system_manager_owner"]={"schema":"hepta.hia.worker-system-manager-owner.v1","scope":v["INSTALLED_SUCCESS_SCOPE"],
  "uid":uid,"gid":gid,"parent_unit":parent,"launch_deadline_monotonic_ns":time.monotonic_ns()+80_000_000_000,"authority":manager_authority}
 started={"job_id":job_id,"launch_nonce":nonce,"invocation_id":invocation,"supervisor_pid":supervisor_pid,"supervisor_uid":uid,
  "supervisor_identity":{"kind":"proc_start_ticks","value":boot+":34567"}}
 origin={"schema":"hepta.hia.worker-cgroup-origin.v1","job_id":job_id,"launch_nonce":nonce,"unit":b["unit"]+".service",
  "request_digest":rd,"subject_sha256":b["subject_sha256"],"invocation_id":invocation,"boot_id":boot,
  "cgroup_path":"/"+parent+"/"+b["unit"]+".service","cgroup_device":5,"cgroup_inode":600,"cgroup_namespace":"cgroup:[17]",
  "supervisor_pid":supervisor_pid,"supervisor_uid":uid,"supervisor_start_ticks":"34567"}
 files={"request.json":canonical(request),"launch.json":canonical({"backend":"systemd_system_owned_parent","manager_scope":v["INSTALLED_SUCCESS_SCOPE"],
  "unit":b["unit"],"launcher_pid":None}),"started.json":canonical(started),"worker-release-cgroup.json":canonical(origin),
  "stdout.log":b"source-only payload\n","stderr.log":b""}
 custody={"schema":"hepta.hia.worker-terminal-success-original-keeper.v1","bindings":b,"query_sha256":h(canonical(q)),
  "request_sha256":h(files["request.json"]),"pid":23456,"start_ticks":78901,"uid":uid,"boot_id":boot,
  "socket":c["socket_name"](b,nonce) if "p" in c else "hepta-terminal-success-"+h(canonical({"owner":b["owner_sha256"],"job":job_id,"nonce":nonce})),
  "expires_monotonic_ns":time.monotonic_ns()+80_000_000_000,"profile":v["INSTALLED_SUCCESS_PROFILE"],"cold_qualified":False,"cross_boot_qualified":False}
 files[v["CUSTODY_NAME"]]=canonical(custody)
 class Job:
  def read(self,name,limit,*args,**kwargs):
   raw=files[name];assert len(raw)<=limit;return raw
 jobio=Job()
 p["namespace_id"]=lambda:17
 p["ticks"]=lambda pid:78901
 c["p"]=types.SimpleNamespace(**p)
 c["core"]=types.SimpleNamespace(**t)
 c["native"]=types.SimpleNamespace(SOURCE_SHA=v["SUCCESS_SOURCE"])
 c["query"]=c["_original_query"]
 c["original"]=c["_original_data"]
 c["boot"]=lambda:boot
 c["os"]=types.SimpleNamespace(geteuid=lambda:uid,getpid=lambda:23456)
 data=c["_original_data"](jobio,q,files[v["CUSTODY_NAME"]]);binding=data["binding"]

 terminal={"terminal_publication_protocol":1,"job_id":job_id,"launch_nonce":nonce,"exit_code":0,"timed_out":False,"cancelled":False,
  "output_complete":True,"output_durable":True,"status_authoritative":True,"launch_confirmed":True,"child_reaped":True,
  "effect_unknown":False,"effect_outcome":"observed","supervisor_error":None,"supervisor_cleanup_errors":[],
  "log_bytes":{name:{"seen":len(files[name+".log"]),"stored":len(files[name+".log"])} for name in ("stdout","stderr")},
  "log_synced":{"stdout":True,"stderr":True},"log_truncated":{"stdout":False,"stderr":False},"log_errors":{"stdout":None,"stderr":None},
  "hia_terminal":{"bindings_hex":binding.hex(),"child_wait_errno":errno.ECHILD,"child_exit_code":0,
   "log_sha256":{name:h(files[name+".log"]) for name in ("stdout","stderr")}}}
 files["exit.json"]=canonical(terminal)
 files["exit.witness.json"]=canonical({"terminal_publication_protocol":1,"job_id":job_id,"launch_nonce":nonce,"exit_sha256":h(files["exit.json"])})
 # Fixed inert decision packets describe the published ABI, never an executed native policy.
 def receipt(operation):
  return struct.pack("<8Q",int.from_bytes(b"HHTSRS01","little"),1,0,operation,4,operation,0,0)+binding[:32]+binary(files["exit.json"])+binary(files["worker-release-cgroup.json"])+bytes.fromhex(v["SUCCESS_SOURCE"])+bytes.fromhex(rd)+bytes.fromhex(b["lease_sha256"])
 prior=receipt(1);files[v["RETAIN_NAME"]]=prior
 pin_identities=[[5,600,stat.S_IFDIR|0o755,0,0],[5,601,stat.S_IFREG|0o644,0,0],[5,602,stat.S_IFREG|0o644,0,0]]
 class Pin:
  directory=10;events=11;processes=12
  identities=pin_identities;record=data["pin_record"]
  def check(self):pass
  def read(self,fd,limit):
   assert fd in (11,12)
   return (b"",errno.ENODEV) if removed_unit else ((b"populated 0\nfrozen 0\n" if fd==11 else b""),0)
  def identity(self,fd):return pin_identities[{10:0,11:1,12:2}[fd]]
 pin=Pin()
 def member_open(name,flags,dir_fd=None):
  assert name=="cgroup.events" and dir_fd==10
  if removed_unit:raise FileNotFoundError(errno.ENOENT,"source-only removed member")
  return 11
 def unit_open(path):
  assert path==origin["cgroup_path"]
  if removed_unit:raise FileNotFoundError(errno.ENOENT,"source-only removed path")
  return 10
 p["os"]=types.SimpleNamespace(O_RDONLY=REAL_OS.O_RDONLY,O_CLOEXEC=REAL_OS.O_CLOEXEC,O_NOFOLLOW=REAL_OS.O_NOFOLLOW,
  fstat=lambda fd:types.SimpleNamespace(st_dev=5,st_ino=600,st_nlink=0 if removed_unit else 1),open=member_open,close=lambda fd:None)
 p["Path"]=lambda path:types.SimpleNamespace(read_text=lambda:boot)
 props={"LoadState":"loaded","ActiveState":"active","SubState":"exited","Result":"success","MainPID":"0","ExecMainPID":str(supervisor_pid),
  "InvocationID":invocation,"Description":"Hepta Runtime job "+job_id+" "+nonce,"RemainAfterExit":"yes","Restart":"no",
  "KillMode":"control-group","ProtectControlGroups":"yes","NoNewPrivileges":"yes","Delegate":"no","ControlGroup":origin["cgroup_path"]}
 p["show"]=lambda unit:copy.deepcopy(props)
 p["cgroup_fd"]=unit_open
 p["capture"]=lambda path,limit:files[path.name]
 c["p"]=types.SimpleNamespace(**p)
 packet,facts=c["packet"](jobio,q,files[v["CUSTODY_NAME"]],2,pin,prior)
 assert len(packet)==3008 and len(prior)==256
 parent_path="/"+parent;parent_invocation="3"*32
 initial={"directory":{"device":5,"inode":700,"mode":stat.S_IFDIR|0o755,"mount_id":42,"link":"/sys/fs/cgroup"+parent_path},
  "events_fd":{"device":5,"inode":701,"mode":stat.S_IFREG|0o644,"mount_id":42,"link":"/sys/fs/cgroup"+parent_path+"/cgroup.events"},
  "events":None}
 def event_fixture(population):
  raw=("populated "+population+"\nfrozen 0\n").encode()
  m["os"]=types.SimpleNamespace(lseek=lambda *args:0,SEEK_SET=0,read=lambda *args:raw)
  return m["read_events"](21)
 initial["events"]=event_fixture("0");live_events=event_fixture("1")
 def parent_props(active):
  return {"Id":parent,"LoadState":"loaded","ActiveState":"active" if active else "inactive","SubState":"active" if active else "dead",
   "ControlGroup":parent_path if active else "","StopWhenUnneeded":"no","FragmentPath":"","SourcePath":"","DropInPaths":"",
   "Transient":"no","InvocationID":parent_invocation if active else ""}
 active=parent_props(True);inactive=parent_props(False)
 m["parent_properties"](active,parent,active=True,invocation=parent_invocation)
 m["parent_properties"](inactive,parent,active=False,invocation=parent_invocation)
 cg=object.__new__(m["OriginalCgroup"]);cg.directory=20;cg.stream=21;cg.path=parent_path;cg.initial=copy.deepcopy(initial)
 def parent_observation(removed):
  d=copy.deepcopy(initial["directory"]);e=copy.deepcopy(initial["events_fd"])
  if removed:d["link"]+=" (deleted)"
  m["fd_identity"]=lambda fd:copy.deepcopy(d if fd==20 else e)
  def read_event_bytes(fd,limit):
   assert fd==21 and limit==4097
   if removed:raise OSError(errno.ENODEV,"source-only original kernfs removed")
   return b"populated 0\nfrozen 0\n"
  def open_parent(path):
   assert path==parent_path
   if removed:raise FileNotFoundError(errno.ENOENT,"source-only original parent absent")
   return 20
  m["open_cgroup"]=open_parent
  m["os"]=types.SimpleNamespace(fstat=lambda fd:types.SimpleNamespace(st_dev=5,st_ino=700),close=lambda fd:None,
   lseek=lambda *args:0,SEEK_SET=0,read=read_event_bytes)
  raw=[];kernel=cg.observe_terminal(record=raw.append);assert len(raw)==1
  return kernel,raw[0]
 retained=[parent_observation(False) for _ in range(3)]
 removed=[parent_observation(True) for _ in range(2)]
 zero=[{"manager":active,"kernel":row[0]} for row in retained]
 cleanup={"schema":"hepta.hia.worker-owned-parent-cleanup.v1","manager_scope":v["INSTALLED_SUCCESS_SCOPE"],"parent_unit":parent,
  "parent_invocation":parent_invocation,"unit_invocation":invocation,"initial":initial,"terminal_zero":zero[:2],
  "before_cleanup_zero":zero[2],"removed":{"manager":inactive,"kernel":removed[0][0],"manager_representation":"synthesized_inactive"},
  "cleanup_complete":True,"cleanup_errors":[]}
 lifecycle=[("preflight",{"manager":inactive,"path":parent_path,"path_errno":2}),
  ("start_intent",{"parent_unit":parent,"launch_deadline_monotonic_ns":request["system_manager_owner"]["launch_deadline_monotonic_ns"]}),
  ("created",{"manager":active,"initial":initial}),
  ("before_exec",{"manager":active,"directory":initial["directory"],"events_fd":initial["events_fd"],"events":live_events})]
 lifecycle+=list(zip(("terminal_before","terminal_after","before_cleanup"),[row[1] for row in retained]))
 lifecycle+=[("after_stop",row[1]) for row in removed]
 files[v["MANAGER_NAME"]]=b"".join(canonical({"schema":"hepta.hia.worker-system-manager-observation.v1",
  "bindings":b,"request_sha256":h(files["request.json"]),"kind":label,"value":value}) for label,value in lifecycle)
 proof={"schema":"hepta.hia.worker-terminal-success-custody-proof.v1","bindings":b,"query_sha256":h(canonical(q)),
  "config_sha256":ledger["config_sha256"],"terminal_source_sha256":v["SUCCESS_SOURCE"],"terminal_image_sha256":v["SUCCESS_IMAGE"],
  "terminal_request_hex":packet.hex(),"native_result_hex":receipt(2).hex(),"observations":facts,
  "manager_scope":v["INSTALLED_SUCCESS_SCOPE"],"owned_parent_cleanup":cleanup}
 files[v["PROOF_NAME"]]=canonical(proof)
 return {"files":files,"bindings":b,"owner":owner,"owner_raw":owner_raw,"job":job,"authority":authority,"pair":pair,
  "proof":proof,"query":q,"origin":origin,"request":request,"binding":binding}

def verify(row):
 return v["validate_proof"](row["files"],row["bindings"],row["owner"],row["pair"])
def changed_json(row,name,fn):
 obj=json.loads(row["files"][name]);fn(obj);row["files"][name]=canonical(obj)
def proof_change(row,fn):changed_json(row,v["PROOF_NAME"],fn)

class OriginalSerializerControls(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.retained=fixture(False);cls.removed=fixture(True)
 def setUp(self):self.row=copy.deepcopy(self.retained)
 def rejects(self,change):
  change(self.row)
  with self.assertRaises(ValueError):verify(self.row)
 def test_original_serializers_retained_packet(self):
  self.assertEqual(verify(self.row),self.row["proof"])
 def test_original_serializers_removed_packet(self):
  self.assertEqual(verify(self.removed),self.removed["proof"])
 def test_actual_job_binding_interoperability(self):
  owner,b=v["bind"](self.row["owner_raw"],self.row["job"],self.row["authority"])
  self.assertEqual(owner,self.row["owner"]);self.assertEqual(b,self.row["bindings"])
 def test_reject_connected_protocol_even_null(self):
  for key in ("hia_worker_execution_protocol","hia_native_read_execution_protocol"):
   job=copy.deepcopy(self.row["job"]);job[key]=None
   with self.subTest(key=key),self.assertRaises(ValueError):v["bind"](self.row["owner_raw"],job,self.row["authority"])
 def test_reject_owner_connected_protocol_even_null(self):
  owner=copy.deepcopy(self.row["owner"]);owner["execution_protocol"]=None
  with self.assertRaises(ValueError):v["bind"](wire(owner),self.row["job"],self.row["authority"])
 def test_reject_old_sudo_profile(self):
  self.rejects(lambda row:row["owner"]["terminal"]["selection"].update(profile="same-boot-system-manager-sudo-n-success-development-v1"))
 def test_reject_generic_installed_scope(self):
  self.rejects(lambda row:row["owner"].update(manager_scope="system-manager-installed-gateway-v1"))
 def test_reject_other_runtime_commit(self):
  self.rejects(lambda row:row["pair"]["runtime"].update(commit="a"*40))
 def test_reject_other_runtime_tree(self):
  self.rejects(lambda row:row["pair"]["runtime"].update(tree="b"*40))
 def test_reject_other_core_commit(self):
  self.rejects(lambda row:row["pair"]["core"].update(commit="a"*40))
 def test_reject_root_installation_uid_boolean(self):
  self.rejects(lambda row:changed_json(row,"request.json",lambda o:o["system_manager_owner"]["authority"]["installation"].update(uid=False)))
 def test_reject_unpinned_source_closure(self):
  self.rejects(lambda row:changed_json(row,"request.json",lambda o:o["hia_worker_terminal_sources"].update(manager="# replacement\n")))
 def test_reject_original_supervisor_lifetime(self):
  self.rejects(lambda row:changed_json(row,"started.json",lambda o:o["supervisor_identity"].update(value="other:34567")))
 def test_reject_exit_boolean_code(self):
  self.rejects(lambda row:changed_json(row,"exit.json",lambda o:o.update(exit_code=False)))
 def test_reject_unknown_effect(self):
  self.rejects(lambda row:changed_json(row,"exit.json",lambda o:o.update(effect_unknown=True,effect_outcome="unknown")))
 def test_reject_incomplete_original_output(self):
  self.rejects(lambda row:row["files"].update({"stdout.log":row["files"]["stdout.log"][:-1]}))
 def test_reject_witness_other_exit(self):
  self.rejects(lambda row:changed_json(row,"exit.witness.json",lambda o:o.update(exit_sha256=digest("other exit"))))
 def test_reject_other_keeper_uid(self):
  self.rejects(lambda row:changed_json(row,v["CUSTODY_NAME"],lambda o:o.update(uid=1001)))
 def test_reject_different_terminal_source(self):
  self.rejects(lambda row:proof_change(row,lambda o:o.update(terminal_source_sha256=digest("other source"))))
 def test_reject_different_terminal_image(self):
  self.rejects(lambda row:proof_change(row,lambda o:o.update(terminal_image_sha256=digest("other image"))))
 def test_reject_retention_used_as_consume(self):
  self.rejects(lambda row:proof_change(row,lambda o:o.update(native_result_hex=row["files"][v["RETAIN_NAME"]].hex())))
 def test_reject_forged_retention_outcome(self):
  def change(row):
   raw=bytearray(row["files"][v["RETAIN_NAME"]]);raw[32:40]=struct.pack("<Q",3);row["files"][v["RETAIN_NAME"]]=bytes(raw)
  self.rejects(change)
 def test_reject_rehashed_original_packet_binding(self):
  def change(row):
   def mutate(o):
    packet=bytearray.fromhex(o["terminal_request_hex"]);packet[300]^=1
    o["terminal_request_hex"]=packet.hex();o["observations"]["input_sha256"]=h(packet)
   proof_change(row,mutate)
  self.rejects(change)
 def test_reject_rehashed_original_packet_budget(self):
  def change(row):
   def mutate(o):
    packet=bytearray.fromhex(o["terminal_request_hex"])
    start=struct.unpack_from("<Q",packet,28*8)[0]
    struct.pack_into("<Q",packet,29*8,start+15_000_000_001)
    o["terminal_request_hex"]=packet.hex();o["observations"]["input_sha256"]=h(packet)
   proof_change(row,mutate)
  self.rejects(change)
 def test_reject_rehashed_descriptor_errno(self):
  def change(row):
   def mutate(o):
    packet=bytearray.fromhex(o["terminal_request_hex"]);struct.pack_into("<Q",packet,3008-128+8,13)
    o["terminal_request_hex"]=packet.hex();o["observations"]["input_sha256"]=h(packet)
    o["observations"]["before"]["events_errno"]=13
   proof_change(row,mutate)
  self.rejects(change)
 def test_reject_original_descriptor_replacement(self):
  self.rejects(lambda row:proof_change(row,lambda o:o["observations"]["after"]["original_descriptor_identities"][1].__setitem__(1,999)))
 def test_reject_parent_cleanup_false(self):
  self.rejects(lambda row:proof_change(row,lambda o:o["owned_parent_cleanup"].update(cleanup_complete=False)))
 def test_reject_parent_descriptor_replacement(self):
  self.rejects(lambda row:proof_change(row,lambda o:o["owned_parent_cleanup"]["removed"]["kernel"]["directory"].update(inode=999)))
 def test_reject_parent_removed_path_errno(self):
  self.rejects(lambda row:proof_change(row,lambda o:o["owned_parent_cleanup"]["removed"]["kernel"].update(original_path_errno=13)))
 def test_reject_parent_invocation_replacement(self):
  self.rejects(lambda row:proof_change(row,lambda o:o["owned_parent_cleanup"]["removed"]["manager"].update(InvocationID="8"*32)))
 def test_reject_absent_consume_removal_observation(self):
  self.rejects(lambda row:row["files"].update({v["MANAGER_NAME"]:b"".join(row["files"][v["MANAGER_NAME"]].splitlines(keepends=True)[:-1])}))
 def test_reject_lifecycle_reordering(self):
  def change(row):
   lines=row["files"][v["MANAGER_NAME"]].splitlines(keepends=True);lines[4],lines[5]=lines[5],lines[4]
   row["files"][v["MANAGER_NAME"]]=b"".join(lines)
  self.rejects(change)
 def test_reject_extra_proof_field(self):
  self.rejects(lambda row:proof_change(row,lambda o:o.update(unmodeled=True)))
 def test_reject_missing_original_member(self):
  self.rejects(lambda row:row["files"].pop("launch.json"))
 def test_complete_original_release_audit(self):
  b=self.row["bindings"];proofsha=h(self.row["files"][v["PROOF_NAME"]]);host=self.row["authority"]["host"]
  intent={"host":host,"subject":b["job_id"],"action":"hia_release_terminal_intent","outcome":{"lease_sha256":b["lease_sha256"],
   "owner_sha256":b["owner_sha256"],"process_launch_authorized":False,"installed_release_deletion_authorized":False}}
  result={"host":host,"subject":b["job_id"],"action":"hia_release_terminal_result","outcome":{"status":"RELEASED","proof_sha256":proofsha,
   "sequence":3,"changed":True,"installed_release_deletion_authorized":False}}
  raw=canonical(intent)+canonical(result)
  self.assertEqual(v["audit_for"](raw,b,proofsha,3,host)["result_line"],2)
  hold=copy.deepcopy(result);hold["outcome"]={"status":"HOLD","reconcile":"observe_original","installed_release_deletion_authorized":False}
  with self.assertRaises(ValueError):v["audit_for"](raw+canonical(hold),b,proofsha,3,host)
 def test_original_serializers_and_observer_files_unchanged(self):
  self.assertEqual(observer.read_bytes(),observer_raw)
  for name,raw in SOURCE_BYTES.items():self.assertEqual((SOURCE_ROOT/name).read_bytes(),raw)
  self.assertEqual(FORBIDDEN,[])

 def test_save_preserves_original_write_or_sync_error_with_close_error(self):
  for stage in ("write","fsync"):
   with self.subTest(stage=stage):
    primary=OSError(errno.ENOSPC,"original "+stage+" failure")
    secondary=OSError(errno.EIO,"original descriptor close failure")
    calls=[]
    def fail(error):
     def run(*args):raise error
     return run
    fake=types.SimpleNamespace(**{k:getattr(REAL_OS,k) for k in ("O_WRONLY","O_CREAT","O_EXCL","O_NOFOLLOW","O_CLOEXEC")})
    fake.open=lambda *args:71
    fake.write=fail(primary) if stage=="write" else lambda fd,raw:len(raw)
    fake.fchmod=lambda *args:None
    fake.fsync=fail(primary) if stage=="fsync" else lambda *args:None
    def close(fd):
     calls.append(fd);raise secondary
    fake.close=close
    original=v["os"];v["os"]=fake
    try:
     with self.assertRaises(OSError) as caught:v["save"]("/inert/no-write",b"source-only")
     self.assertIs(caught.exception,primary)
     self.assertEqual(calls,[71])
     self.assertEqual(primary.__notes__,["output close: "+repr(secondary)])
    finally:v["os"]=original
 def test_save_reports_close_only_error_without_readback(self):
  secondary=OSError(errno.EIO,"original descriptor close failure")
  fake=types.SimpleNamespace(**{k:getattr(REAL_OS,k) for k in ("O_WRONLY","O_CREAT","O_EXCL","O_NOFOLLOW","O_CLOEXEC")})
  fake.open=lambda *args:72;fake.write=lambda fd,raw:len(raw)
  fake.fchmod=lambda *args:None;fake.fsync=lambda *args:None
  def close(fd):
   assert fd==72;raise secondary
  fake.close=close;original=v["os"];v["os"]=fake
  try:
   with self.assertRaises(OSError) as caught:v["save"]("/inert/no-write",b"source-only")
   self.assertIs(caught.exception,secondary)
   self.assertEqual(secondary.__notes__,["output close"])
  finally:v["os"]=original

if __name__=="__main__":
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(OriginalSerializerControls))
 print(json.dumps({"schema":"hia.audit.installed-terminal-inert-serializer-controls.v1","tests":result.testsRun,
  "failures":len(result.failures),"errors":len(result.errors),"skips":len(result.skipped),
  "observer":{"path":str(observer),"bytes":len(observer_raw),"sha256":h(observer_raw)},
  "original_source_pins":{name:{"bytes":len(raw),"sha256":h(raw)} for name,raw in SOURCE_BYTES.items()},
  "actual_native_executed":False,"actual_rust_mcp_executed":False,"actual_manager_executed":False,
  "inert_success_result_packets_not_native_decisions":True,"whole_product_qualified":False},sort_keys=True))
 raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
