import base64,hashlib,json,os,pathlib,re,shutil,signal,stat,subprocess,sys,time,traceback,zlib
BASE=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/runtime-composition-source-controls-c6f101-38b4-v2")
SOURCE=BASE/"source"
EVIDENCE=BASE/"evidence"
TMP=BASE/"tmp"
EXPECTED_HEAD="c6f101f9ccee85560053af7a18a2c52a846cdfaf"
EXPECTED_TREE="990f4b8a17c77fa01eddcccc58143ba51bdcab88"
PARENT="2e9e5b627689c7921be5593bb9949c7708a301c5"
CACHE_HEAD="fe62398854adf9126bf6dab225fb97259210b2cf"
CACHE_TREE="4cc686279b755beb0696fa015bbc3775361c7f09"
MAIN="199cd498309fceed40f11e4ea2844e5e32463a8a"
OLD=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/runtime-composition-source-controls-fe623-38b4-v1/source")
RUST=pathlib.Path("/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin")
EXPECTED_NEW_PATHS=109
EXPECTED_FILES=9165
EXPECTED_SOURCE_BYTES=357815097
PINS={"tests/hia_native_helper_mcp_integration.py":"632501211a673c3cfbce0f4adc5d4257438f3e81307d6cad6ecaccc88c9c83e7","tests/test_hia_native_helper_mcp_integration.py":"946af3d47a901030e7afcba456e716312281fb53207f132f1b6ce03eca565ef5",".github/workflows/hia-audited-candidate-integration.yml":"2e0d1db37e7cb7259d16660339ee7b76bd1d7d9f08b435fb78ee1cd57532a04d",".github/workflows/hia-common-native-integration.yml":"2d8471a4968422894e3527dc71249181ab0eb4f6176e1b978a02281536b2b824"}
ROOT_MERGE_PROOF=bytes.fromhex("7b0a202022736368656d61223a202268657074612e61756469742e72756e74696d653139392d66653632332d636f6d706f736974696f6e2d64657369676e2e7631222c0a20202262617365223a202264656266386130646265656665343835663735306439366563353038626237363662613338333132222c0a2020227175616c69666965645f736f75726365223a202266653632333938383534616466393132366266366461623232356662393732353932313062326366222c0a202022696e636f6d696e67223a202231393963643439383330396663656564343066313165346561323834346535653332343633613861222c0a202022736f757263655f626c6f62735f6265666f7265223a20393030342c0a202022696e636f6d696e675f61646465645f7061746873223a203130392c0a202022696e636f6d696e675f6279746573223a20343938333632302c0a202022636f6e666c69637473223a205b5d2c0a20202272656d6f766564223a205b5d2c0a202022616c6c5f64656c74615f6e65775f696e5f7175616c69666965645f736f75726365223a20747275652c0a202022616c6c5f64656c74615f6e616d6573706163655f6578616374223a20747275652c0a202022616c6c393030345f7072696f725f736f757263655f626c6f62735f707265736572766564223a20747275652c0a202022636f6d706f7365645f66696c6573223a20393131332c0a202022636f6d706f7365645f6279746573223a203335353936393635322c0a20202270726f706f7365645f74726565223a202234653330666235343962636664313364336138616534633137656663303731666635313062353564222c0a2020226e61746976655f6f725f776f726b65725f6578656375746564223a2066616c73652c0a2020227175616c696669636174696f6e5f7472616e73666572726564223a2066616c73652c0a2020227075626c69636174696f6e5f706172656e74223a202232653965356236323736383963373932316265353539336262393934396337373038613330316335222c0a2020227075626c69636174696f6e5f706172656e745f74726565223a202263383138613932393135303664303735633361353631633331303062393330633866386664363634222c0a20202270726f706f7365645f747265655f776974685f6f726967696e616c5f65766964656e6365223a202239393066346238613137633737666130316564646363636335383134336261353162646361623838222c0a202022636f6d706f7365645f66696c65735f776974685f6f726967696e616c5f65766964656e6365223a20393136352c0a202022636f6d706f7365645f62797465735f776974685f6f726967696e616c5f65766964656e6365223a203335373831353039372c0a2020226f726967696e616c5f65766964656e63655f66696c65735f707265736572766564223a2035322c0a2020226578697374696e675f72756e74696d655f726f7574655f64656661756c745f6f725f527573745f736f757263655f6368616e676564223a2066616c73652c0a2020227075626c69736865645f636f6d6d6974223a202263366631303166396363656538353536303035336166376131386132633532613834366364666166222c0a2020227075626c69736865645f7265665f7665726966696564223a20747275650a7d0a")
TOOL_PINS=json.loads("{\"cargo\":{\"bytes\":42185192,\"path\":\"/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo\",\"sha256\":\"841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66\"},\"python\":{\"bytes\":7477160,\"path\":\"/usr/bin/python3.14\",\"sha256\":\"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41\"},\"rustc\":{\"bytes\":644784,\"path\":\"/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc\",\"sha256\":\"bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6\"},\"rustfmt\":{\"bytes\":5295560,\"path\":\"/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustfmt\",\"sha256\":\"56b31ad3ec8fe0277a2884a189e243b8f04e9b48e5fd22e547c1516c5f8fd34c\"}}")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def wire(value):return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)+"\n").encode()
def put(path,raw):
 with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
def save(name,value):put(EVIDENCE/name,wire(value))
def notice(value):print(json.dumps(value,sort_keys=True),flush=True)
env=dict(os.environ)
env.update(PYTHONDONTWRITEBYTECODE="1",TMPDIR=str(TMP),GIT_TERMINAL_PROMPT="0",CARGO_NET_OFFLINE="true",RUSTUP_TOOLCHAIN="1.95.0",RUSTFMT=str(RUST/"rustfmt"))
env["PATH"]=str(RUST)+":/usr/bin:/bin"
# Git fixtures must not load an operator's global hooks, filters or signing rules.
env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_OPTIONAL_LOCKS="0")
report={"schema":"hepta.audit.runtime-source-controls.v1","status":"HOLD","source_head":EXPECTED_HEAD,"source_tree":EXPECTED_TREE,"commands":[],"source_before":None,"source_after":None,"source_unchanged":False,"scope":{"unit_and_source_controls_only":True,"actual_worker_execution":False,"actual_ssh_campaign":False,"permission_or_cgroup_experiments":False,"rust_compiled":False,"historical_rust_results_relabelled":False,"new_hia_namespace_product_qualified":False,"old_source_gate_replayed":False,"unit_declared_methods":101,"unit_effective_cases_expected":104,"unit_inherited_cases":3,"rea_cases_expected":29},"limits":{"ordinary_command_wall_seconds":120,"git_fetch_wall_seconds":180,"child_cleanup_seconds":3,"durable_outer_wall_seconds":900,"inner_supervisor_wall_seconds":840,"budget_provenance":"independent source-only supervisor; original workflows have job limits but no per-command timeout","business_budgets_modified":False,"retries":0}}
started=time.monotonic()
GLOBAL_DEADLINE=started+840
def command(label,argv,*,cwd=BASE,limit=120,required=True,stdin_path=None):
 limit=min(limit,int(GLOBAL_DEADLINE-time.monotonic()))
 if limit<=0:raise RuntimeError("source supervisor deadline reached before command")
 out=EVIDENCE/(label+".stdout");err=EVIDENCE/(label+".stderr");begin=time.monotonic_ns()
 row={"label":label,"argv":[str(x) for x in argv],"cwd":str(cwd),"wall_limit_seconds":limit,"cleanup_seconds":3,"timeout":False}
 report["commands"].append(row)
 notice({"event":"COMMAND_STARTED","label":label})
 with out.open("xb") as stdout,err.open("xb") as stderr:
  input_handle=stdin_path.open("rb") if stdin_path is not None else None
  try:
   proc=subprocess.Popen(row["argv"],cwd=cwd,env=env,stdin=input_handle if input_handle is not None else subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
  finally:
   if input_handle is not None:input_handle.close()
  row["pid"]=proc.pid
  try:proc.wait(timeout=limit)
  except subprocess.TimeoutExpired:
   row["timeout"]=True
   try:os.killpg(proc.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:proc.wait(timeout=3)
   except subprocess.TimeoutExpired:
    try:os.killpg(proc.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    proc.wait(timeout=3)
  row["returncode"]=proc.returncode
  stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
 row["wall_ns"]=str(time.monotonic_ns()-begin)
 for key,path in (("stdout",out),("stderr",err)):
  raw=path.read_bytes();row[key]={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
 notice({"event":"COMMAND_COMPLETED","label":label,"returncode":row["returncode"],"timeout":row["timeout"],"wall_ns":row["wall_ns"]})
 if required and (row["returncode"]!=0 or row["timeout"]):raise RuntimeError(label+" failed")
 return out.read_bytes(),err.read_bytes(),row
def git(label,args,*,root=SOURCE,limit=60,required=True):
 return command(label,["git","--no-replace-objects","-C",root,*args],cwd=BASE,limit=limit,required=required)
def snapshot(label):
 raw,_,_=git(label+"-tree",["ls-tree","-r","-z","--full-tree","HEAD"])
 rows=[]
 for entry in raw.split(b"\0"):
  if not entry:continue
  metadata,name=entry.split(b"\t",1);mode,kind,blob=metadata.decode("ascii").split()
  if kind!="blob" or mode not in ("100644","100755"):raise RuntimeError("unsupported source entry")
  rel=name.decode("utf-8");p=pathlib.PurePosixPath(rel)
  if p.is_absolute() or ".." in p.parts:raise RuntimeError("noncanonical source path")
  path=SOURCE/rel;info=path.lstat()
  if not stat.S_ISREG(info.st_mode):raise RuntimeError("nonregular source entry: "+rel)
  raw=path.read_bytes()
  if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=blob:raise RuntimeError("source differs from Git: "+rel)
  if bool(info.st_mode&0o111)!=(mode=="100755"):raise RuntimeError("source executable mode differs: "+rel)
  rows.append({"path":rel,"git_mode":mode,"mode":format(stat.S_IMODE(info.st_mode),"04o"),"git_blob":blob,"bytes":len(raw),"sha256":sha(raw)})
 rows.sort(key=lambda r:r["path"]);full=wire(rows);path=EVIDENCE/(label+".json");put(path,full)
 status,_,_=git(label+"-status",["status","--porcelain","--untracked-files=all"])
 if status:raise RuntimeError("source is dirty")
 return rows,{"path":str(path),"files":len(rows),"bytes":len(full),"sha256":sha(full),"clean":True}

def check_inventory(rows,old_rows):
 by_path={row["path"]:row for row in rows}
 def pairs(items):
  obj={}
  for key,value in items:
   if key in obj:raise RuntimeError("duplicate inventory JSON key")
   obj[key]=value
  return obj
 ledger_path="docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"
 ledger_raw=(SOURCE/ledger_path).read_bytes()
 if sha(ledger_raw)!="4eb9a530626685e6ee82e03c0a559840f99b3ddbf4bc44e6eb6155ffccf8f0e1":raise RuntimeError("original ledger bytes changed")
 ledger=json.loads(ledger_raw,object_pairs_hook=pairs)
 mapped=ledger["runtime"]["source_files"]
 if len(mapped)!=373 or len({item["path"] for item in mapped})!=373:raise RuntimeError("mapped source inventory count differs")
 observations=[]
 for item in mapped:
  name=item["path"];actual=by_path[name]
  if actual["bytes"]!=item["bytes"] or actual["sha256"]!=item["sha256"]:raise RuntimeError("mapped source differs: "+name)
  old=old_rows.get(name)
  if old is None or old["mode"]!=actual["git_mode"] or old["git_blob"]!=actual["git_blob"]:raise RuntimeError("mapped source object differs fromfe623: "+name)
  observations.append({"path":name,"bytes":actual["bytes"],"sha256":actual["sha256"],"git_blob":actual["git_blob"],"git_mode":actual["git_mode"]})
 save("MAPPED-373-SOURCE-INPUTS.json",observations)
 path="hia/native/runtime_mcp_sources.json";raw=(SOURCE/path).read_bytes()
 if sha(raw)!="36acc3363ec4dc3ab86b5eb86ca0a0936f40b8f6f2b86e4baaf615f7bd5b1c84":raise RuntimeError("native inventory original bytes changed")
 record=json.loads(raw,object_pairs_hook=pairs)
 if record.get("schema")!="hepta.runtime.public-source-closure.v2" or len(record["sources"])!=2721:raise RuntimeError("native source inventory schema/count differs")
 native=[]
 def observed(name,want):
  relative=pathlib.PurePosixPath(name)
  if relative.is_absolute() or ".." in relative.parts or relative.as_posix()!=name:raise RuntimeError("noncanonical native source")
  actual=by_path["hia/"+name]
  if actual["bytes"]!=want["bytes"] or actual["sha256"]!=want["sha256"]:raise RuntimeError("declared native source bytes differ: "+name)
  return {"path":"hia/"+name,"bytes":actual["bytes"],"sha256":actual["sha256"],"git_blob":actual["git_blob"],"git_mode":actual["git_mode"]}
 for name,want in sorted(record["sources"].items()):native.append(observed(name,want))
 save("HIA-2721-DECLARED-SOURCE-INPUTS.json",native)
 routes=record["source_registration"]["routes"];owners={};packed=[]
 if len(routes)!=39:raise RuntimeError("registered source route count differs")
 for route in routes:
  name=route["owner_source"]
  if name is None:
   if route.get("packed_capability") is not True or route["name"]!="weight_bellman_plan":raise RuntimeError("unknown packed-source exception")
   packed.append({"name":route["name"],"packed_capability":True,"not_a_missing_source_file":True})
   continue
  row=observed(name,route["owner_source_identity"])
  if name in owners and owners[name]!=row:raise RuntimeError("inconsistent repeated source owner")
  owners[name]=row
 if len(owners)!=18 or len(packed)!=1:raise RuntimeError("direct owner/source exception count differs")
 save("HIA-DIRECT-SOURCE-OWNERS.json",{"owners":owners,"packed":packed,"source_registration_only":True,"public_routes_executed":False,"current_product_qualified":False})
 return {"mapped_source_files":len(observations),"mapped_source_objects_equal_fe623":True,"declared_hia_source_files":len(native),"direct_owner_sources":len(owners),"packed_exception":packed,"all_declared_bytes_and_sha256_match":True,"public_routes_executed":0,"declared_136_tool_boundary_qualified":False,"current_hia_product_qualified":False,"old_native_qualification_transferred":False}

before_rows=None
try:
 if not BASE.is_dir() or any((BASE/name).exists() for name in ("source","evidence","tmp")):raise RuntimeError("fresh owned base required")
 EVIDENCE.mkdir();TMP.mkdir(mode=0o700)
 resources={"meminfo":pathlib.Path("/proc/meminfo").read_text(),"disk_free_bytes":shutil.disk_usage(BASE).free,"loadavg":list(os.getloadavg()),"cpu_affinity":sorted(os.sched_getaffinity(0))}
 available=int(re.search(r"^MemAvailable:\s+(\d+) kB$",resources["meminfo"],re.M).group(1))*1024
 if available<4*(1<<30) or resources["disk_free_bytes"]<3*(1<<30):raise RuntimeError("insufficient fresh source-gate resources")
 save("RESOURCES.json",resources)
 if not OLD.is_dir() or OLD.resolve()!=OLD:raise RuntimeError("exact supplied cache absent")
 cache_head,_,_=git("cache-head",["rev-parse","HEAD"],root=OLD)
 cache_tree,_,_=git("cache-tree",["rev-parse","HEAD^{tree}"],root=OLD)
 if cache_head.decode().strip()!=CACHE_HEAD or cache_tree.decode().strip()!=CACHE_TREE:raise RuntimeError("cache identity differs")
 cache_status,_,_=git("cache-status-before",["status","--porcelain","--untracked-files=all"],root=OLD)
 if cache_status:raise RuntimeError("supplied cache dirty")
 report["object_source"]={"path":str(OLD),"head":CACHE_HEAD,"read_only":True}
 command("clone-private-cache",["git","clone","--no-local","--no-hardlinks","--no-checkout","--",OLD.as_uri(),str(SOURCE)],limit=180)
 # Replace only the failed network fetch with the exact public object transport.
 # The ordinary clone, checkout, private-store guards and source gates remain below.
 transport_started=time.monotonic()
 transport_deadline=min(GLOBAL_DEADLINE,transport_started+180)
 transport_root=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/runtime-c6-exact-object-transport-38b4-v1")
 if not transport_root.is_dir() or transport_root.resolve()!=transport_root:raise RuntimeError("exact compressed transport directory absent")
 transport_pins=[(450000, '0fb7fb730a94c591943fe594e363840b228c79522ab2327b15bf1c03fd81cf58'), (450000, 'de5cbb11a0e2f9a2f4f47104563a484c96502a767065d9410f690d3facb8f36d'), (450000, '7307e4d59296f2f9c931882a54e942a07c0631c530e87711f10ba1cff9f816b6'), (450000, 'b264fa7aee13fc12303023f254a1da99da5bcbade3aa181171a571041df18f31'), (450000, '44bd96c51a8fe623e5edbae4e5daf8b4fe488f7f36e67714e8d8d0f95a305d3d'), (450000, 'd4d8704b2eccd5f5cac8bd780ad0aa57a5a2489d7351064da8d35fbc08531515'), (64179, 'dcb382312e1672464dc2cca19ef8b4bb6a5088ecf3384fc0a9f7384b27c08f22')]
 transport_fragments=[];transport_physical=[]
 for transport_number,(transport_size,transport_sha) in enumerate(transport_pins):
  transport_path=transport_root/("compressed.%03d.bin"%transport_number)
  transport_info=transport_path.lstat()
  if not stat.S_ISREG(transport_info.st_mode) or transport_info.st_nlink!=1 or transport_info.st_uid!=os.getuid():raise RuntimeError("unowned/nonregular compressed transport member")
  transport_body=transport_path.read_bytes()
  transport_after=transport_path.lstat()
  transport_stamp=(transport_info.st_dev,transport_info.st_ino,transport_info.st_size,transport_info.st_mtime_ns,transport_info.st_ctime_ns)
  if transport_stamp!=(transport_after.st_dev,transport_after.st_ino,transport_after.st_size,transport_after.st_mtime_ns,transport_after.st_ctime_ns):raise RuntimeError("compressed transport changed during capture")
  if len(transport_body)!=transport_size or sha(transport_body)!=transport_sha:raise RuntimeError("compressed transport member bytes differ")
  transport_fragments.append(transport_body)
  transport_physical.append({"path":str(transport_path),"bytes":transport_size,"sha256":transport_sha,"stamp":list(transport_stamp)})
 transport_compressed=b"".join(transport_fragments)
 if len(transport_compressed)!=2764179 or sha(transport_compressed)!="608a856e5cfa000379bf38ec766d61955f9a19871d71092d0f515d5cf29a347b":raise RuntimeError("complete compressed transport differs")
 transport_decoder=zlib.decompressobj()
 transport_raw=transport_decoder.decompress(transport_compressed,9174713)
 if not transport_decoder.eof or transport_decoder.unused_data or transport_decoder.unconsumed_tail:raise RuntimeError("compressed transport stream is incomplete or has extra bytes")
 transport_raw+=transport_decoder.flush()
 if len(transport_raw)!=9174712 or sha(transport_raw)!="ef36598e924565eab7a48c15c8886777181cc4c05e52655b9a6015593b1da6fe":raise RuntimeError("complete original object payload differs")
 transport=json.loads(transport_raw)
 if set(transport)!={"schema","repository","base_head","base_tree","source_head","source_tree","new_paths","commits","blobs","scope"}:raise RuntimeError("unexpected object payload fields")
 if transport["schema"]!="hepta.audit.exact-git-object-transport.v1" or transport["repository"]!="TrillionniumFoundation/hepta-runtime":raise RuntimeError("object transport domain differs")
 if (transport["base_head"],transport["base_tree"],transport["source_head"],transport["source_tree"])!=(CACHE_HEAD,CACHE_TREE,EXPECTED_HEAD,EXPECTED_TREE):raise RuntimeError("object transport source identity differs")
 if len(transport["blobs"])!=155 or len(transport["commits"])!=3 or len(transport["new_paths"])!=161:raise RuntimeError("exact object inventory counts differ")
 transport_objects={};transport_object_rows=[]
 for transport_kind,transport_entries in (("blob",transport["blobs"]),("commit",transport["commits"])):
  for transport_item in transport_entries:
   transport_keys={"sha","type","bytes","sha256","base64"}|({"path"} if transport_kind=="blob" else set())
   if set(transport_item)!=transport_keys or transport_item["type"]!=transport_kind:raise RuntimeError("unexpected exact object record")
   transport_oid=transport_item["sha"]
   if re.fullmatch("[0-9a-f]{40}",transport_oid) is None or transport_oid in transport_objects:raise RuntimeError("duplicate/noncanonical object identity")
   transport_data=base64.b64decode(transport_item["base64"],validate=True)
   transport_git=hashlib.sha1(transport_kind.encode()+b" "+str(len(transport_data)).encode()+bytes([0])+transport_data).hexdigest()
   if len(transport_data)!=transport_item["bytes"] or sha(transport_data)!=transport_item["sha256"] or transport_git!=transport_oid:raise RuntimeError("original complete object hash differs")
   transport_objects[transport_oid]=(transport_kind,transport_data)
   transport_object_rows.append({"git_object":transport_oid,"type":transport_kind,"bytes":len(transport_data),"sha256":sha(transport_data)})
 transport_paths={}
 for transport_item in transport["new_paths"]:
  if set(transport_item)!={"path","mode","sha","size"}:raise RuntimeError("unexpected source delta entry")
  transport_name=transport_item["path"];transport_rel=pathlib.PurePosixPath(transport_name)
  if transport_rel.is_absolute() or ".." in transport_rel.parts or transport_rel.as_posix()!=transport_name or "\n" in transport_name or "\t" in transport_name or "\0" in transport_name or transport_name in transport_paths:raise RuntimeError("noncanonical/repeated source delta path")
  if transport_item["mode"] not in ("100644","100755") or transport_item["sha"] not in transport_objects:raise RuntimeError("source delta lacks an exact object")
  transport_kind,transport_data=transport_objects[transport_item["sha"]]
  if transport_kind!="blob" or len(transport_data)!=transport_item["size"]:raise RuntimeError("source delta object type or length differs")
  transport_paths[transport_name]=transport_item
 transport_evidence={name:item for name,item in transport_paths.items() if name.startswith("docs/audit/evidence/runtime-source-composition-fe623-20261214-38b4/")}
 transport_hia={name:item for name,item in transport_paths.items() if name.startswith("hia/authoring/source_map_v1/")}
 if len(transport_evidence)!=52 or len(transport_hia)!=109 or set(transport_evidence)|set(transport_hia)!=set(transport_paths):raise RuntimeError("source delta namespace differs")
 if {item["sha"] for item in transport_paths.values()}!={oid for oid,(kind,data) in transport_objects.items() if kind=="blob"}:raise RuntimeError("unused or missing source blob")
 transport_stages=(
  (CACHE_HEAD,transport_evidence,"c818a9291506d075c3a561c3100b930c8f8fd664",PARENT,[CACHE_HEAD]),
  ("debf8a0dbeefe485f750d96ec508bb766ba38312",transport_hia,"64b79d1baacf050d93cabbc510f2bbd69a702107",MAIN,["debf8a0dbeefe485f750d96ec508bb766ba38312"]),
  (PARENT,transport_hia,EXPECTED_TREE,EXPECTED_HEAD,[PARENT,MAIN]),
 )
 if {oid for oid,(kind,data) in transport_objects.items() if kind=="commit"}!={stage[3] for stage in transport_stages}:raise RuntimeError("unexpected exact commit set")
 for transport_base,transport_delta,transport_tree,transport_commit,transport_parents in transport_stages:
  transport_kind,transport_data=transport_objects[transport_commit]
  transport_headers=transport_data.split(bytes([10,10]),1)[0].splitlines()
  if [line[5:].decode("ascii") for line in transport_headers if line.startswith(b"tree ")]!=[transport_tree] or [line[7:].decode("ascii") for line in transport_headers if line.startswith(b"parent ")]!=transport_parents:raise RuntimeError("original public commit headers differ")
 transport_store=EVIDENCE/"TRANSPORT-OBJECTS"
 transport_store.mkdir()
 put(EVIDENCE/"EXACT-OBJECT-PAYLOAD.json",transport_raw)
 for transport_oid,(transport_kind,transport_data) in transport_objects.items():
  put(transport_store/(transport_oid+"."+transport_kind),transport_data)
 transport_private_index=EVIDENCE/"EXACT-TRANSPORT.index"
 transport_checkout_index=SOURCE/".git/index"
 transport_checkout_index_before=transport_checkout_index.read_bytes() if transport_checkout_index.exists() else None
 def transport_git_command(label,args,*,stdin_path=None):
  remaining=int(transport_deadline-time.monotonic())
  if remaining<=0:raise RuntimeError("exact object transport exceeded original fetch wall limit")
  if "GIT_INDEX_FILE" in env:raise RuntimeError("inherited Git index selection is not the private transport index")
  env["GIT_INDEX_FILE"]=str(transport_private_index)
  try:
   return command(label,["git","--no-replace-objects","-C",SOURCE,*args],cwd=BASE,limit=min(120,remaining),stdin_path=stdin_path)
  finally:
   del env["GIT_INDEX_FILE"]
 for transport_oid,(transport_kind,transport_data) in transport_objects.items():
  if transport_kind!="blob":continue
  transport_out,_,_=transport_git_command("import-blob-"+transport_oid,["hash-object","-t","blob","-w","--stdin"],stdin_path=transport_store/(transport_oid+".blob"))
  if transport_out.decode("ascii").strip()!=transport_oid:raise RuntimeError("written Git blob differs")
 transport_tree_observations=[]
 for transport_base,transport_delta,transport_tree,transport_commit,transport_parents in transport_stages:
  transport_git_command("import-read-base-"+transport_commit,["read-tree",transport_base])
  transport_index=b"".join((item["mode"]+" "+item["sha"]+"\t"+name+"\n").encode("utf-8") for name,item in sorted(transport_delta.items()))
  transport_index_path=EVIDENCE/("IMPORT-INDEX-"+transport_commit+".txt")
  put(transport_index_path,transport_index)
  transport_git_command("import-index-"+transport_commit,["update-index","--index-info"],stdin_path=transport_index_path)
  transport_out,_,_=transport_git_command("import-tree-"+transport_commit,["write-tree"])
  if transport_out.decode("ascii").strip()!=transport_tree:raise RuntimeError("normal Git tree reconstruction differs")
  transport_out,_,_=transport_git_command("import-commit-"+transport_commit,["hash-object","-t","commit","-w","--stdin"],stdin_path=transport_store/(transport_commit+".commit"))
  if transport_out.decode("ascii").strip()!=transport_commit:raise RuntimeError("written original commit differs")
  transport_out,_,_=transport_git_command("import-commit-readback-"+transport_commit,["cat-file","commit",transport_commit])
  if transport_out!=transport_objects[transport_commit][1]:raise RuntimeError("full original commit readback differs")
  transport_tree_observations.append({"base":transport_base,"added_paths":len(transport_delta),"tree":transport_tree,"commit":transport_commit,"parents":transport_parents,"original_commit_bytes_equal":True})
 for transport_item in transport_physical:
  transport_path=pathlib.Path(transport_item["path"]);transport_info=transport_path.lstat()
  if [transport_info.st_dev,transport_info.st_ino,transport_info.st_size,transport_info.st_mtime_ns,transport_info.st_ctime_ns]!=transport_item["stamp"] or sha(transport_path.read_bytes())!=transport_item["sha256"]:raise RuntimeError("compressed supply changed after exact import")
 transport_checkout_index_after=transport_checkout_index.read_bytes() if transport_checkout_index.exists() else None
 if transport_checkout_index_after!=transport_checkout_index_before or "GIT_INDEX_FILE" in env:raise RuntimeError("normal checkout index changed during private tree import")
 if time.monotonic()>transport_deadline:raise RuntimeError("exact object transport exceeded original fetch wall limit")
 report["exact_object_transport"]={"source":str(transport_root),"compressed":{"bytes":len(transport_compressed),"sha256":sha(transport_compressed)},"payload":{"bytes":len(transport_raw),"sha256":sha(transport_raw)},"fragments":transport_physical,"objects":transport_object_rows,"trees":transport_tree_observations,"source_paths":len(transport_paths),"blob_objects":155,"commit_objects":3,"normal_git_hash_object_and_read_tree":True,"dedicated_transport_index":str(transport_private_index),"normal_checkout_index_unchanged":True,"complete_original_commit_readback":True,"network_fetch_executed":False,"old_raw_objects_000_read":False,"new_shallow_boundary_written":False,"manual_commit_reconstruction":False,"wall_limit_seconds":180,"wall_seconds":time.monotonic()-transport_started}
 save("EXACT-OBJECT-TRANSPORT.json",report["exact_object_transport"])
 git("checkout",["-c","core.autocrlf=false","checkout","--detach",EXPECTED_HEAD],limit=120)
 gitdir=SOURCE/".git"
 if not gitdir.is_dir() or gitdir.is_symlink() or (gitdir/"objects/info/alternates").exists():raise RuntimeError("private Git store required")
 actual_gitdir,_,_=git("private-git-path",["rev-parse","--absolute-git-dir"])
 if actual_gitdir.decode().strip()!=str(gitdir):raise RuntimeError("shared Git directory")
 for directory,dirs,names in os.walk(gitdir):
  if any((pathlib.Path(directory)/name).is_symlink() for name in dirs):raise RuntimeError("Git directory symlink")
  for name in names:
   info=(pathlib.Path(directory)/name).lstat()
   if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise RuntimeError("shared/nonregular Git file")
 def parse_tree(raw):
  result={}
  for entry in raw.split(b"\0"):
   if not entry:continue
   fields,name=entry.split(b"\t",1);mode,kind,blob=fields.decode().split();path=name.decode()
   if path in result or kind!="blob" or mode not in ("100644","100755"):raise RuntimeError("unexpected tree entry")
   result[path]={"mode":mode,"git_blob":blob}
  return result
 cache_tree_raw,_,_=git("original-cache-tree",["ls-tree","-r","-z","--full-tree",CACHE_HEAD])
 parent_tree_raw,_,_=git("original-parent-tree",["ls-tree","-r","-z","--full-tree",PARENT])
 main_tree_raw,_,_=git("incoming-main-tree",["ls-tree","-r","-z","--full-tree",MAIN])
 current_tree_raw,_,_=git("composed-tree",["ls-tree","-r","-z","--full-tree",EXPECTED_HEAD])
 old_rows=parse_tree(cache_tree_raw);parent_rows=parse_tree(parent_tree_raw);main_rows=parse_tree(main_tree_raw);merged=parse_tree(current_tree_raw)
 added=set(merged)-set(parent_rows)
 if len(old_rows)!=9004 or len(parent_rows)!=9056 or len(main_rows)!=9039 or len(merged)!=EXPECTED_FILES or len(added)!=EXPECTED_NEW_PATHS:raise RuntimeError("composition counts differ")
 if any(merged.get(name)!=row for name,row in parent_rows.items()):raise RuntimeError("original source/evidence object changed")
 if any(parent_rows.get(name)!=row for name,row in old_rows.items()):raise RuntimeError("fe623 source object changed in evidence parent")
 if any(not name.startswith("hia/authoring/source_map_v1/") or main_rows.get(name)!=merged[name] for name in added):raise RuntimeError("incoming source-map object differs")
 inherited_differences={name:{"incoming":row,"retained":merged.get(name)} for name,row in main_rows.items() if merged.get(name)!=row}
 if any(name not in old_rows or merged.get(name)!=old_rows[name] for name in inherited_differences):raise RuntimeError("unexpected incoming-main difference")
 save("RETAINED-BASELINE-MAIN-DIFFERENCES.json",inherited_differences)
 put(EVIDENCE/"ROOT-MERGE-PROOF.json",ROOT_MERGE_PROOF)
 if sha(ROOT_MERGE_PROOF)!="4559c2e07f9c1806aede7ee5d49743d5ebc66afbb95aa7dae4762f87a2eb9178":raise RuntimeError("root source proof differs")
 delta=[{"path":name,**merged[name]} for name in sorted(added)]
 save("MERGE-ADDED-PATHS.json",delta)
 report["source_delta"]={"parent":PARENT,"incoming_main":MAIN,"cache":CACHE_HEAD,"added":len(added),"modified_parent_paths":0,"removed_parent_paths":0,"all9004_previous_source_objects_preserved":True,"all52_evidence_objects_preserved":True,"private_git_store":True,"new_shallow_boundary_written":False,"manual_commit_reconstruction":False,"manifest":{"path":str(EVIDENCE/"MERGE-ADDED-PATHS.json"),"bytes":len(wire(delta)),"sha256":sha(wire(delta))}}
 cache_head_after,_,_=git("cache-head-after",["rev-parse","HEAD"],root=OLD)
 cache_status_after,_,_=git("cache-status-after",["status","--porcelain","--untracked-files=all"],root=OLD)
 if cache_head_after!=cache_head or cache_status_after!=cache_status:raise RuntimeError("read-only cache identity changed")
 head,_,_=git("source-head",["rev-parse","HEAD"])
 tree,_,_=git("source-tree",["rev-parse","HEAD^{tree}"])
 if head.decode().strip()!=EXPECTED_HEAD or tree.decode().strip()!=EXPECTED_TREE:raise RuntimeError("source identity mismatch")
 commit,_,_=git("source-commit",["cat-file","-p","HEAD"])
 if hashlib.sha1(b"commit "+str(len(commit)).encode()+b"\0"+commit).hexdigest()!=EXPECTED_HEAD:raise RuntimeError("actual commit object hash differs")
 put(EVIDENCE/"SOURCE-COMMIT.raw",commit)
 parents=[x.split(" ",1)[1] for x in commit.split(b"\n\n",1)[0].decode().splitlines() if x.startswith("parent ")]
 if parents!=[PARENT,MAIN]:raise RuntimeError("source parents mismatch")
 changed_raw,_,_=git("exact-added-paths",["diff","--name-status","-z",PARENT,EXPECTED_HEAD])
 changed_fields=changed_raw.decode().split("\0")
 if changed_fields[-1]!="":raise RuntimeError("unterminated Git source delta")
 changed_fields.pop()
 if len(changed_fields)%2:raise RuntimeError("malformed Git source delta")
 changed_rows=list(zip(changed_fields[0::2],changed_fields[1::2]))
 if len(changed_rows)!=EXPECTED_NEW_PATHS or any(len(row)!=2 or row[0]!="A" for row in changed_rows) or {row[1] for row in changed_rows}!=added:raise RuntimeError("source delta differs from exact disjoint additions")
 changed=added
 inputs={}
 for name in ("Cargo.toml","Cargo.lock","build.rs","src","vendor"):
  left,_,_=git("old-domain-"+name.replace(".","_"),["rev-parse",PARENT+":"+name])
  right,_,_=git("new-domain-"+name.replace(".","_"),["rev-parse",EXPECTED_HEAD+":"+name])
  if left!=right:raise RuntimeError("Rust input domain changed: "+name)
  inputs[name]=left.decode().strip()
 report["unchanged_rust_input_objects"]=inputs
 for path,pin in PINS.items():
  if sha((SOURCE/path).read_bytes())!=pin:raise RuntimeError("reviewed path pin mismatch: "+path)
 before_rows,report["source_before"]=snapshot("SOURCE-BEFORE")
 if len(before_rows)!=EXPECTED_FILES or sum(row["bytes"] for row in before_rows)!=EXPECTED_SOURCE_BYTES:raise RuntimeError("complete source inventory differs from public tree")
 report["mapped_and_hia_inventory"]=check_inventory(before_rows,old_rows)
 save("SOURCE-READY.json",{"head":EXPECTED_HEAD,"tree":EXPECTED_TREE,"parents":parents,"source":report["source_before"],"added_path_count":len(changed),"source_delta":report["source_delta"],"unchanged_rust_input_objects":inputs,"reviewed_path_pins":PINS,"qualification":False})
 toolpaths={"python":pathlib.Path(sys.executable).resolve(),"cargo":RUST/"cargo","rustfmt":RUST/"rustfmt","rustc":RUST/"rustc"}
 report["tools"]={}
 for name,path in toolpaths.items():
  raw=path.read_bytes();report["tools"][name]={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
  if report["tools"][name]!=TOOL_PINS[name]:raise RuntimeError("original source-gate tool bytes changed: "+name)
 command("python-version",[sys.executable,"--version"])
 cargo_version,_,_=command("cargo-version",[RUST/"cargo","--version"])
 rustc_version,_,_=command("rustc-version",[RUST/"rustc","--version"])
 command("rustfmt-version",[RUST/"rustfmt","--version"])
 if not cargo_version.startswith(b"cargo 1.95.0 ") or not rustc_version.startswith(b"rustc 1.95.0 "):raise RuntimeError("toolchain not exact1.95")
 def unittest_result(label,stderr,expected):
  matches=re.findall(rb"Ran ([0-9]+) tests? in ([0-9.]+)s",stderr)
  if len(matches)!=1 or int(matches[0][0])!=expected:raise RuntimeError(label+" test count differs")
  if not re.search(rb"(?:^|\n)OK\s*$",stderr) or re.search(rb"\bskipped\b|\bexpected failure\b|\bunexpected success\b",stderr,re.I):raise RuntimeError(label+" not complete strict OK")
  return {"tests_run":expected,"failures":0,"errors":0,"skips":0,"runner_seconds":matches[0][1].decode(),"raw_log_sha256":sha(stderr)}
 command("cargo-fmt",[RUST/"cargo","fmt","--all","--","--check"],cwd=SOURCE)
 _,rea_stderr,_=command("rea-source-tests",[sys.executable,"-B","tests/rea_compatibility_ledger_tests.py","-v"],cwd=SOURCE)
 report["rea_tests"]=unittest_result("rea-source-tests",rea_stderr,29)
 mapping_stdout,_,_=command("rea-check-mapping",[sys.executable,"-B","scripts/rea_compatibility_ledger.py","check-mapping"],cwd=SOURCE)
 report["mapping_stdout_sha256"]=sha(mapping_stdout)
 report["mapping_report"]=json.loads(mapping_stdout)
 mapping=report["mapping_report"]
 if mapping.get("mapping_check")!="PASS" or mapping.get("raw_reference_authenticity")!="NOT_REVERIFIED" or mapping.get("parity_gate")!="OPEN" or mapping.get("open_tools")!=229 or mapping.get("qualified_tools")!=0:raise RuntimeError("mapping scope or open qualification changed")
 _,integration_stderr,_=command("integration-source-tests",[sys.executable,"-I","-B","tests/test_hia_native_helper_mcp_integration.py","-v"],cwd=SOURCE)
 report["integration_tests"]=unittest_result("integration-source-tests",integration_stderr,104)
 report["status"]="PASS"
except BaseException as error:
 report["status"]="HOLD";report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
finally:
 if before_rows is not None:
  try:
   after_rows,report["source_after"]=snapshot("SOURCE-AFTER")
   report["source_unchanged"]=(after_rows==before_rows)
   if not report["source_unchanged"]:report["status"]="HOLD";report["source_error"]="full tracked bytes/modes changed"
  except BaseException as error:
   report["status"]="HOLD";report["source_error"]=str(error)
 report["wall_seconds"]=time.monotonic()-started
 if EVIDENCE.is_dir():
  save("RESULT.json",report);raw=(EVIDENCE/"RESULT.json").read_bytes()
  notice({"status":report["status"],"result":str(EVIDENCE/"RESULT.json"),"bytes":len(raw),"sha256":sha(raw),"source_unchanged":report["source_unchanged"]})
 else:notice({"status":"HOLD","error":report.get("error")})
raise SystemExit(0 if report["status"]=="PASS" and report["source_unchanged"] else 1)
