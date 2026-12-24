"""Finite inert controls for CI identity, filesystem custody and orchestration."""
import argparse,ast,hashlib,importlib.util,json,os,pathlib,sys,tempfile,types,unittest
from unittest import mock
p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument("--root",type=pathlib.Path,required=True)
args,rest=p.parse_known_args();sys.argv=[sys.argv[0],*rest];ROOT=args.root
def module(name,file):
 spec=importlib.util.spec_from_file_location(name,ROOT/file)
 value=importlib.util.module_from_spec(spec);sys.modules[name]=value;spec.loader.exec_module(value);return value
c=module("_ci_controls_common","ci_common.py")
r=module("_ci_controls_rebind","rebind_original_adapters.py")
m=module("_ci_controls_main","run_installed_native_read_ci.py")
policy=module("_ci_controls_policy","compile_success_policy.py")
class Controls(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix="ci-interface-inert-")
  self.root=pathlib.Path(self.tmp.name).resolve()
 def tearDown(self):self.tmp.cleanup()
 def put(self,name,raw=b"inert\n",mode=0o600):
  p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True)
  p.write_bytes(raw);p.chmod(mode);return p
 def authority(self,host="ci-original-producers"):
  return{"host":host,"ssh_target":"ssh://owned@127.0.0.1:22022","remote_state_dir":str(self.root/"remote"),
   "execution_mode":"operator","controller_state_dir":str(self.root/"controller"),
   "worker_state_root":str(self.root/"store")}
 def test_metadata_complete_inverse_preserves_functions(self):
  raw=b"A = {'bytes': 4, 'sha256': 'old'}\nB=7\ndef f():\n    return A,B\n"
  new,report=c.metadata_rebind(raw,{"A":"{'bytes': 5, 'sha256': 'new'}"})
  self.assertTrue(report["full_inverse_bytes_equal"]);self.assertTrue(report["all_other_AST_equal"])
  self.assertEqual(ast.dump(ast.parse(raw).body[-1]),ast.dump(ast.parse(new).body[-1]))
  self.assertEqual(new.replace(b"A = {'bytes': 5, 'sha256': 'new'}",b"A = {'bytes': 4, 'sha256': 'old'}"),raw)
 def test_metadata_rejects_missing_ambiguous_or_statement_injection(self):
  for raw,changes in((b"A=1\n",{"B":"2"}),(b"A=1\nA=2\n",{"A":"3"}),(b"A=1\n",{"A":"2\nB=3"})):
   with self.assertRaises(ValueError):c.metadata_rebind(raw,changes)
 def test_first_capture_rejects_same_bytes_new_inode(self):
  p=self.put("capture");held=c.Capture();held.read(p);replacement=self.put("replacement")
  os.replace(replacement,p)
  with self.assertRaisesRegex(ValueError,"captured input changed"):held.read(p)
 def test_capture_retains_read_error_when_close_also_fails(self):
  p=self.put("capture");original=os.close;failure=OSError("original read failure")
  def bad_close(fd):original(fd);raise OSError("secondary close failure")
  with mock.patch.object(c.os,"read",side_effect=failure),mock.patch.object(c.os,"close",side_effect=bad_close):
   with self.assertRaises(OSError)as caught:c.capture(p,100)
  self.assertIs(caught.exception,failure);self.assertIn("secondary close",str(caught.exception.__notes__))
 def test_publication_retains_write_error_when_close_also_fails(self):
  original=os.close;failure=OSError("original write failure")
  def bad_close(fd):original(fd);raise OSError("secondary close failure")
  with mock.patch.object(c.os,"write",side_effect=failure),mock.patch.object(c.os,"close",side_effect=bad_close):
   with self.assertRaises(OSError)as caught:c.publish(self.root/"new",b"hello")
  self.assertIs(caught.exception,failure);self.assertIn("secondary close",str(caught.exception.__notes__))
 def test_explicit_host_projection_inverse_and_full_authority(self):
  raw=(ROOT/"originals-r2/seed_fixed_store.py").read_bytes()
  new,relation=r.fixed_store_host_projection(raw,"ci-original-producers")
  self.assertTrue(relation["full_inverse_bytes_equal"]);self.assertTrue(relation["all_other_functions_unchanged"])
  oldnodes={n.name:ast.dump(n,include_attributes=False)for n in ast.parse(raw).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  newnodes={n.name:ast.dump(n,include_attributes=False)for n in ast.parse(new).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  self.assertEqual({k:v for k,v in oldnodes.items()if k!="validate_authority"},
   {k:v for k,v in newnodes.items()if k!="validate_authority"})
  fn=next(n for n in ast.parse(new).body if isinstance(n,ast.FunctionDef)and n.name=="validate_authority")
  ns={"require":c.require,"pin":c.data_pin,"decode":c.decode,"absolute":c.absolute,
   "AUTHORITY_KEYS":set(self.authority()),"STATE_ROOT":self.authority()["worker_state_root"]}
  exec(compile(ast.Module(body=[fn],type_ignores=[]),"<original-host-identity-control>","exec"),ns)
  value=c.wire(self.authority())[:-1];ns["AUTHORITY_PIN"]=c.data_pin(value)
  self.assertEqual(ns["validate_authority"](value),self.authority())
  old=c.wire(self.authority("ai395"))[:-1];ns["AUTHORITY_PIN"]=c.data_pin(old)
  with self.assertRaises(ValueError):ns["validate_authority"](old)
  changed=self.authority();changed["worker_state_root"]=str(self.root/"other")
  changed=c.wire(changed)[:-1];ns["AUTHORITY_PIN"]=c.data_pin(changed)
  with self.assertRaises(ValueError):ns["validate_authority"](changed)
 def test_host_projection_refuses_unknown_host_or_changed_predicate(self):
  raw=(ROOT/"originals-r2/seed_fixed_store.py").read_bytes()
  with self.assertRaises(ValueError):r.fixed_store_host_projection(raw,"other")
  with self.assertRaises(ValueError):r.fixed_store_host_projection(raw.replace(b'value["host"]=="ai395"',b'value["host"]=="other"'),"ci-original-producers")
 def test_complete_actual_adapter_rebinding_and_dependency_pins(self):
  held=c.Capture();raw=held.read(ROOT/"originals-r2/ORIGINAL_ASSETS.json")
  manifest=c.decode(raw);assets={}
  for name,row in manifest["files"].items():
   path=ROOT/"originals-r2"/name;data=held.read(path,row,cap=2<<20)
   assets[name]={"path":str(path),**c.data_pin(data)}
  authority=self.put("authority.json",c.wire(self.authority())[:-1]);ap=held.pin(authority)
  workspace=self.root/"workspace";workspace.mkdir()
  selected=r.bind_initial(held,assets,str(pathlib.Path(sys.executable).resolve()),self.root/"Runtime",self.root/"Core",workspace,ap)
  files=selected["files"]
  rm=c.decode(held.reference(files["READER_MANIFEST.json"]))
  self.assertEqual((rm["source_test_methods"],rm["source_modules"]),(234,17))
  self.assertEqual(set(rm["readers"]),set(r.READER_ORDER))
  outer=c.literal_assignments(held.reference(files["run_fixed_store_seed.py"]))
  self.assertEqual(outer["OWNER_VALIDATOR_PIN"],r.pin_only(files["initialize_declared_ledger.py"]))
  self.assertEqual(outer["CHILD_PIN"],r.pin_only(files["seed_fixed_store.py"]))
  self.assertEqual(outer["MANIFEST_PIN"],r.pin_only(files["READER_MANIFEST.json"]))
  child=c.literal_assignments(held.reference(files["seed_fixed_store.py"]))
  self.assertEqual(child["AUTHORITY_PIN"],r.pin_only(ap));self.assertEqual(child["STATE_ROOT"],self.authority()["worker_state_root"])
  projection=c.literal_assignments(held.reference(files["fixed_store_projection.py"]))
  self.assertEqual(projection["READER"],r.pin_only(files["run_original_word_worker.py"]))
  self.assertEqual(child["PROJECTION_PIN"],r.pin_only(files["fixed_store_projection.py"]))
  base=self.put("base.json",b"{}\n");generated=self.put("generated.json",b"{}\n")
  late=r.bind_authors_after_generation(held,selected,held.pin(base),held.pin(generated),assets["B3.image.bin"])
  io=c.literal_assignments(held.reference(late["files"]["RUN_IO_AUTHOR.py"]))
  self.assertEqual(io["CONFIG"]["helper"],files["run_original_source_gate.py"])
  self.assertEqual(io["CONFIG"]["authors"]["word"],files["author_word_slots.py"])
  held.recheck()
 def test_authority_rebinding_rejects_lf_and_old_host_before_assets(self):
  for raw in(c.wire(self.authority()),c.wire(self.authority("ai395"))[:-1]):
   root=self.root/("w"+str(len(list(self.root.iterdir()))));root.mkdir()
   a=self.put("a"+root.name,raw);held=c.Capture()
   with self.assertRaisesRegex(ValueError,"canonical actual authority|explicit disposable authority"):r.bind_initial(held,{},str(pathlib.Path(sys.executable).resolve()),self.root/"R",self.root/"C",root,held.pin(a))
 def test_archive_preserves_raw_original_identity(self):
  source=self.root/"source";source.mkdir()
  p=self.put("source/report.json",b'{"inert":true}\n');before=c.capture(p,100)
  result=m.archive_tree(source,self.root/"archive")
  self.assertEqual(result["file_count"],1);self.assertFalse(result["private_ssh_files_included"])
  row=result["files"][0]
  self.assertEqual(pathlib.Path(row["retained"]["path"]).read_bytes(),before[0])
  self.assertEqual(c.capture(p,100),before);self.assertEqual(row["original_physical"],list(before[1]))
 def test_archive_rejects_private_keys_and_symlinks(self):
  source=self.root/"source";source.mkdir()
  (source/".ssh").mkdir()
  with self.assertRaises(ValueError):m.archive_tree(source,self.root/"archive1")
  (source/".ssh").rmdir();(source/"link").symlink_to(self.put("original"))
  with self.assertRaises(ValueError):m.archive_tree(source,self.root/"archive2")
 def test_transfer_does_not_adopt_nonroot_owned_tree(self):
  source=self.root/"source";source.mkdir()
  if source.stat().st_uid==0:self.skipTest("this refusal fixture requires non-root source ownership")
  before=c.stamp(source.stat())
  with self.assertRaises(ValueError):m.transfer_new_tree(source,12345,12345)
  self.assertEqual(c.stamp(source.stat()),before)
 def test_root_git_is_exact_original_runner_not_safe_directory(self):
  repo=self.root/"repo";repo.mkdir();q=repo/m.QUAL;q.mkdir(parents=True)
  paths=[m.QUAL+"/run_installed_native_read_ci.py",m.QUAL+"/prepare_ci_input.py",".github/workflows/hia-installed-native-read-ci.yml"]
  records=[]
  for rel in paths:
   p=repo/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b"inert\n")
   blob=hashlib.sha1(b"blob 6\0inert\n").hexdigest()
   records.append(b"100644 blob "+blob.encode()+b"\t"+rel.encode()+b"\0")
  outputs=[b"1"*40+b"\n",b"2"*40+b"\n",b"".join(records)]
  calls=[]
  def run(argv,**kw):calls.append((argv,kw));return types.SimpleNamespace(returncode=0,stdout=outputs[len(calls)-1],stderr=b"")
  uid=repo.stat().st_uid;gid=repo.stat().st_gid
  if uid==0:self.skipTest("original runner fixture requires nonzero uid")
  with mock.patch.dict(os.environ,{"SUDO_UID":str(uid),"SUDO_GID":str(gid)}),mock.patch.object(m.pwd,"getpwuid",
    return_value=types.SimpleNamespace(pw_name="runner",pw_uid=uid,pw_gid=gid)),mock.patch.object(m.subprocess,"run",side_effect=run):
   result=m.root_harness_snapshot(repo,c.Capture())
  self.assertEqual(len(calls),3);self.assertEqual(len(result["files"]),3)
  for argv,kw in calls:
   self.assertEqual(argv[:8],["/usr/bin/setpriv","--reuid",str(uid),"--regid",str(gid),"--init-groups","--","/usr/bin/git"])
   self.assertNotIn("safe.directory"," ".join(argv));self.assertNotIn("SUDO_UID",kw["env"]);self.assertEqual(kw["timeout"],30)
 def test_root_git_rejects_missing_original_runner(self):
  root=self.root/"repo";root.mkdir()
  with mock.patch.dict(os.environ,{"SUDO_UID":"0","SUDO_GID":"0"}),mock.patch.object(m.subprocess,"run",side_effect=AssertionError("no subprocess")):
   with self.assertRaises(ValueError):m.root_harness_snapshot(root,c.Capture())
 def test_consumer_stage_order_is_two_distinct_actual_reads(self):
  tree=ast.parse((ROOT/"run_installed_native_read_ci.py").read_bytes())
  cls=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=="Fixture")
  fn=next(n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name=="consume_installed")
  calls=[n for n in ast.walk(fn)if isinstance(n,ast.Call)]
  stages=sorted((n.lineno,n.args[0].value)for n in calls if isinstance(n.func,ast.Attribute)
   and n.func.attr=="materialize_consumer"and n.args and isinstance(n.args[0],ast.Constant))
  self.assertEqual([x[1]for x in stages],["driver","terminal"])
  driver=next(n.lineno for n in calls if isinstance(n.func,ast.Attribute)and n.func.attr=="own_command"
   and n.args and isinstance(n.args[0],ast.Constant)and n.args[0].value=="actual-installed-rust-mcp")
  self.assertLess(stages[0][0],driver);self.assertLess(driver,stages[1][0])
 def test_original_phase_plan_preserves_fourteen_and_234(self):
  plan=json.loads((ROOT/"originals-r2/PIPELINE_PLAN.json").read_bytes())
  self.assertEqual(len(plan["phases"]),14)
  self.assertEqual(sum(sum(x[1]for x in p["source_suites"])for p in plan["phases"]),234)
  self.assertEqual(set(plan["data_authors"]),{"inventory","read_set","capsule","word_set","word_capsule","worker"})

class InstallationRetentionControls(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix="ci-installation-retention-inert-");self.base=pathlib.Path(self.tmp.name).resolve()
  self.prefix=self.base/"installed";self.ident="a"*64;self.owner=os.getuid()
  self.original=self.prefix/"u12345"/self.ident;self.original.mkdir(parents=True,mode=0o755);self.original.chmod(0o755)
  self.out=self.base/"retained";self.installer=c.data_pin(b"inert original installer");self.policy=c.data_pin(b"inert policy\n")
  self.config={"operator_uid":12345,"installation_id":self.ident,"policy":self.policy,"gateway":c.data_pin(b"inert gateway\n")}
  self.raw=c.wire(self.config)
  self.receipt={"schema":"hepta.hia.worker-manager-installation-receipt.v1","installation":str(self.original/"INSTALLATION.json"),
   "installation_sha256":c.sha(self.raw),"installer_sha256":self.installer["sha256"],"policy_sha256":self.policy["sha256"]}
  self.bodies={"INSTALLATION.json":self.raw,"INSTALLER_RECEIPT.json":c.wire(self.receipt),
   "policy.py":b"inert policy\n","gateway":b"inert gateway\n"}
  for name,raw in self.bodies.items():
   path=self.original/name;path.write_bytes(raw);path.chmod(m.INSTALLATION_MEMBERS[name][0])
  self.installed={"installation":str(self.original/"INSTALLATION.json"),"installation_sha256":c.sha(self.raw),
   "gateway":str(self.original/"gateway"),"receipt":self.receipt}
 def tearDown(self):self.tmp.cleanup()
 def capture(self):
  with mock.patch.object(m,"INSTALLATION_BASE",self.prefix):
   return m.retain_installation_capture(self.installed,self.out,self.installer,self.policy,self.owner)
 def test_all_four_actual_bytes_retained_after_original_removal(self):
  before={n:c.capture(self.original/n,1<<20)for n in self.bodies}
  held=self.capture();report=c.decode(pathlib.Path(held["record"]["path"]).read_bytes())
  self.assertEqual(set(report["files"]),set(self.bodies));self.assertEqual(report["file_count"],4)
  self.assertFalse(report["actual_gateway_executed_by_this_capture"])
  for name,row in report["files"].items():
   self.assertEqual(pathlib.Path(row["retained"]["path"]).read_bytes(),self.bodies[name])
   self.assertEqual(row["original"]["physical"],list(before[name][1]))
   self.assertEqual(c.capture(self.original/name,1<<20),before[name])
  m.recheck_installation_capture(held)
  for name in self.bodies:(self.original/name).unlink()
  self.original.rmdir()
  held["retained"].recheck()
  for name,row in report["files"].items():self.assertEqual(pathlib.Path(row["retained"]["path"]).read_bytes(),self.bodies[name])
 def test_recheck_refuses_same_bytes_replaced_inode(self):
  held=self.capture();replacement=self.base/"replacement";replacement.write_bytes(self.bodies["gateway"]);replacement.chmod(0o755)
  os.replace(replacement,self.original/"gateway")
  with self.assertRaises(ValueError):m.recheck_installation_capture(held)
 def test_recheck_refuses_changed_bytes_and_retained_copy(self):
  held=self.capture();(self.out/"gateway").write_bytes(b"altered copy\n")
  with self.assertRaises(ValueError):m.recheck_installation_capture(held)
  self.assertEqual((self.original/"gateway").read_bytes(),self.bodies["gateway"])
 def test_closed_directory_rejects_extra_or_missing_member(self):
  extra=self.original/"unexpected";extra.write_bytes(b"unknown")
  with self.assertRaisesRegex(ValueError,"four-member"):self.capture()
  self.assertFalse(self.out.exists());extra.unlink();(self.original/"policy.py").unlink()
  with self.assertRaisesRegex(ValueError,"four-member"):self.capture()
  self.assertFalse(self.out.exists())
 def test_mode_or_configuration_pin_drift_refuses_retention(self):
  path=self.original/"gateway";path.chmod(0o700)
  with self.assertRaisesRegex(ValueError,"owner/mode"):self.capture()
  self.assertFalse(self.out.exists());path.chmod(0o755);path.write_bytes(b"changed gateway\n")
  with self.assertRaises(ValueError):self.capture()
  self.assertFalse(self.out.exists())
 def test_locator_and_original_source_receipt_are_not_rebased(self):
  with mock.patch.object(m,"INSTALLATION_BASE",self.base/"other"):
   with self.assertRaisesRegex(ValueError,"fixed installation locator"):
    m.retain_installation_capture(self.installed,self.out,self.installer,self.policy,self.owner)
  self.assertFalse(self.out.exists())
  self.receipt["installer_sha256"]="b"*64
  (self.original/"INSTALLER_RECEIPT.json").write_bytes(c.wire(self.receipt))
  with self.assertRaisesRegex(ValueError,"receipt/source"):self.capture()
  self.assertFalse(self.out.exists())

class PolicyOriginControls(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix="ci-policy-origin-inert-")
  self.root=pathlib.Path(self.tmp.name).resolve();self.tools=self.root/"tools";self.tools.mkdir()
  self.member=self.tools/"member.py";self.member.write_bytes(b"VALUE=1\n")
  self.rows={"tools/member.py":c.data_pin(self.member.read_bytes())}
  self.old_path=list(sys.path);self.old_modules={n:v for n,v in sys.modules.items()if n=="tools"or n.startswith("tools.")}
  for name in self.old_modules:del sys.modules[name]
  sys.path.insert(0,str(self.root));importlib.invalidate_caches()
  self.namespace=importlib.import_module("tools")
  self.before=policy.tools_directory_identity(self.root);self.held=policy.C.Capture()
 def tearDown(self):
  for name in tuple(sys.modules):
   if name=="tools"or name.startswith("tools."):del sys.modules[name]
  sys.modules.update(self.old_modules);sys.path[:]=self.old_path;self.tmp.cleanup()
 def admit(self,module=None,name="tools"):
  return policy.loaded_core_origin(name,self.namespace if module is None else module,self.root,self.rows,self.held,self.before)
 def test_real_namespace_original_typeerror_and_precise_admission(self):
  self.assertIsNone(self.namespace.__file__)
  with self.assertRaises(TypeError):pathlib.Path(self.namespace.__file__).absolute()
  self.assertEqual(self.admit(),{"namespace":True,"path":str(self.tools),"physical":list(self.before)})
  self.held.recheck()
 def test_additional_namespace_search_location_refused(self):
  outside=self.root/"foreign";outside.mkdir();self.namespace.__path__.append(str(outside))
  with self.assertRaisesRegex(ValueError,"single captured"):self.admit()
 def test_other_none_file_namespace_is_not_skipped(self):
  with self.assertRaisesRegex(ValueError,"only captured tools"):self.admit(name="tools.member")
  fake=types.ModuleType("tools");fake.__file__=None;fake.__package__="tools"
  sys.modules["tools"]=fake
  with self.assertRaisesRegex(ValueError,"spec and loader"):self.admit(module=fake)
 def test_namespace_spec_name_origin_location_and_loader_refused(self):
  spec=self.namespace.__spec__
  for name,value in(("name","outside"),("origin",str(self.member)),("has_location",True),("loader",object())):
   with self.subTest(field=name):
    original=getattr(spec,name)
    try:
     setattr(spec,name,value)
     with self.assertRaisesRegex(ValueError,"spec and loader"):self.admit()
    finally:setattr(spec,name,original)
  with mock.patch.object(self.namespace,"__loader__",object()):
   with self.assertRaisesRegex(ValueError,"spec and loader"):self.admit()
 def test_namespace_search_objects_must_be_actual_shared_path(self):
  spec=self.namespace.__spec__;copy=list(self.namespace.__path__)
  with mock.patch.object(spec,"submodule_search_locations",copy):
   with self.assertRaisesRegex(ValueError,"single captured"):self.admit()
  with mock.patch.object(self.namespace,"__path__",copy):
   with self.assertRaisesRegex(ValueError,"single captured"):self.admit()
  with mock.patch.object(self.namespace.__loader__,"_path",copy):
   with self.assertRaisesRegex(ValueError,"single captured"):self.admit()
 def test_namespace_directory_replacement_keeps_original_identity(self):
  self.admit();old=self.root/"old-tools";self.tools.rename(old);self.tools.mkdir()
  (self.tools/"member.py").write_bytes(b"VALUE=1\n")
  with self.assertRaisesRegex(ValueError,"directory changed"):self.admit()
  self.assertNotEqual(policy.tools_directory_identity(self.root),self.before)
 def test_namespace_directory_symlink_refused(self):
  original=self.root/"original-tools";self.tools.rename(original);self.tools.symlink_to(original,target_is_directory=True)
  with self.assertRaisesRegex(ValueError,"captured Core tools directory"):self.admit()
 def test_regular_file_origin_retains_original_complete_bytes_rule(self):
  module=importlib.import_module("tools.member")
  expected={"path":str(self.member),**c.data_pin(self.member.read_bytes())}
  self.assertEqual(self.admit(module,"tools.member"),expected);self.held.recheck()
  outside=self.root.parent/(self.root.name+"-outside.py");outside.write_bytes(b"VALUE=1\n")
  try:
   with mock.patch.object(module,"__file__",str(outside)):
    with self.assertRaises(ValueError):self.admit(module,"tools.member")
  finally:outside.unlink()
  with mock.patch.object(module,"__file__",None):
   with self.assertRaisesRegex(ValueError,"only captured tools"):self.admit(module,"tools.member")
 def test_namespace_module_replacement_or_wrong_package_refused(self):
  sys.modules["tools"]=types.ModuleType("tools")
  with self.assertRaisesRegex(ValueError,"only captured tools"):self.admit()
  sys.modules["tools"]=self.namespace
  with mock.patch.object(self.namespace,"__package__","outside"):
   with self.assertRaisesRegex(ValueError,"only captured tools"):self.admit()
 def test_declared_regular_initializer_cannot_claim_namespace(self):
  self.rows["tools/__init__.py"]=c.data_pin(b"inert\n")
  with self.assertRaisesRegex(ValueError,"only captured tools"):self.admit()

if __name__=="__main__":unittest.main()
